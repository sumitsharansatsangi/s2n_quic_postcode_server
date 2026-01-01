use anyhow::Result;
use bytes::{Bytes, BytesMut, Buf};
use heapless::Vec;
use s2n_quic::Server;
use tokio::sync::{Semaphore, RwLock};
use tokio::time::{timeout, Duration};
use tracing::{warn, info, error};
use serde::{Serialize, Deserialize};
use std::collections::HashMap;
use std::sync::Arc;

const MAX_FRAME_SIZE: usize = 1024;
const LEN_SIZE: usize = 4;
const MAX_BUFFER: usize = MAX_FRAME_SIZE + LEN_SIZE;
const PROTOCOL_MAGIC: u32 = 0x544F_444F;

// Mobile-friendly timeouts (longer for poor network conditions)
const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const RECEIVE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_STREAMS_PER_CONNECTION: usize = 5;

static GLOBAL_CONN_LIMIT: Semaphore = Semaphore::const_new(1000); // More for mobile users

// User session storage (in production, use Redis or a database)
type UserStore = Arc<RwLock<HashMap<String, UserData>>>;

// #[derive(Clone)]
struct UserData {
    user_id: String,
    todos: Vec<Todo, 32>,
    next_id: u64,
}

#[derive(Serialize, Deserialize, Debug)]
struct Envelope<T> {
    magic: u32,
    auth_token: Option<String>,
    payload: T,
}

#[derive(Serialize, Deserialize, Debug)]
enum Request {
    // Authentication
    Register { username: String, password: String },
    Login { username: String, password: String },
    
    // Todo operations
    Create { title: String },
    List { #[serde(default)] limit: u32 },
    Update { id: u64, title: Option<String>, completed: Option<bool> },
    Delete { id: u64 },
    
    // Mobile-specific operations
    Sync, // Get all todos
    Ping, // Keep-alive for mobile apps
}

#[derive(Serialize, Deserialize, Debug)]
enum Response {
    // Auth responses
    AuthSuccess { token: String, user_id: String },
    AuthFailure { reason: String },
    
    // Todo responses
    Ack,
    Todos(Vec<Todo, 32>),
    Error(String),
    
    // Mobile-specific
    Pong,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
struct Todo {
    id: u64,
    title: String,
    #[serde(default)]
    completed: bool,
}

pub static CERT_PEM: &str = include_str!("../cert.pem");
pub static KEY_PEM: &str = include_str!("../key.pem");

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();
    
    let user_store: UserStore = Arc::new(RwLock::new(HashMap::new()));
    
    let mut server = Server::builder()
        .with_tls((CERT_PEM, KEY_PEM))?
        .with_io("0.0.0.0:4433")?
        .start()?;

    info!("Mobile-ready server running on 0.0.0.0:4433");

    while let Some(conn) = server.accept().await {
        let permit = GLOBAL_CONN_LIMIT.acquire().await?;
        let store = user_store.clone();
        
        info!("New connection (available slots: {})", 
              GLOBAL_CONN_LIMIT.available_permits());

        tokio::spawn(async move {
            let _permit = permit;
            
            if let Err(e) = handle_connection(conn, store).await {
                warn!("Connection error: {:?}", e);
            }
        });
    }

    Ok(())
}

async fn handle_connection(
    mut conn: s2n_quic::connection::Connection,
    user_store: UserStore,
) -> Result<()> {
    let mut stream_count = 0;

    timeout(Duration::from_secs(600), async {
        while let Ok(Some(stream)) = conn.accept_bidirectional_stream().await {
            stream_count += 1;
            
            if stream_count > MAX_STREAMS_PER_CONNECTION {
                warn!("Max streams exceeded");
                break;
            }

            let store = user_store.clone();
            tokio::spawn(async move {
                if let Err(e) = handle_stream(stream, store).await {
                    warn!("Stream error: {:?}", e);
                }
            });
        }
        Ok::<(), anyhow::Error>(())
    }).await??;

    Ok(())
}

async fn handle_stream(
    mut stream: s2n_quic::stream::BidirectionalStream,
    user_store: UserStore,
) -> Result<()> {
    let mut buffer = BytesMut::new();

    info!("Handling new stream");

    timeout(STREAM_IDLE_TIMEOUT, async {
        loop {
            let chunk = match timeout(RECEIVE_TIMEOUT, stream.receive()).await {
                Ok(Ok(Some(data))) => data,
                Ok(Ok(None)) => {
                    info!("Stream closed by client");
                    break;
                }
                Ok(Err(e)) => {
                    error!("Receive error: {:?}", e);
                    return Err(anyhow::anyhow!("receive error: {:?}", e));
                }
                Err(_) => {
                    warn!("Receive timeout");
                    return Err(anyhow::anyhow!("receive timeout"));
                }
            };
            
            info!("Received {} bytes", chunk.len());
            
            if buffer.len() + chunk.len() > MAX_BUFFER {
                warn!("Buffer overflow attempt");
                return Err(anyhow::anyhow!("buffer overflow"));
            }

            buffer.extend_from_slice(&chunk);

            if buffer.len() >= LEN_SIZE {
                let claimed_len = u32::from_le_bytes(
                    buffer[..LEN_SIZE].try_into().unwrap()
                ) as usize;
                
                info!("Frame claims {} bytes", claimed_len);
                
                if claimed_len > MAX_FRAME_SIZE {
                    warn!("Frame too large: {}", claimed_len);
                    return Err(anyhow::anyhow!("frame too large"));
                }
            }

            match try_decode_frame(&mut buffer) {
                Ok(Some(frame)) => {
                    info!("Frame decoded successfully, {} bytes", frame.len());
                    
                    let env: Envelope<Request> = postcard::from_bytes(&frame)
                        .map_err(|e| anyhow::anyhow!("deserialization error: {:?}", e))?;

                    if env.magic != PROTOCOL_MAGIC {
                        error!("Protocol mismatch: expected {:x}, got {:x}", PROTOCOL_MAGIC, env.magic);
                        return Err(anyhow::anyhow!("protocol mismatch"));
                    }

                    info!("Processing request: {:?}", env.payload);
                    let response = handle_request(env, user_store).await?;
                    info!("Generated response: {:?}", response);

                    let payload = postcard::to_vec::<_, MAX_FRAME_SIZE>(&Envelope {
                        magic: PROTOCOL_MAGIC,
                        auth_token: None,
                        payload: response,
                    }).map_err(|e| anyhow::anyhow!("serialization error: {:?}", e))?;

                    info!("Sending response, {} bytes", payload.len());
                    let frame = encode_frame(&payload);
                    
                    timeout(Duration::from_secs(10), stream.send(frame))
                        .await
                        .map_err(|_| anyhow::anyhow!("send timeout"))??;
                    
                    info!("Response sent, finishing stream");
                    let _ = stream.finish();
                    break;
                }

                Ok(None) => {
                    info!("Incomplete frame, waiting for more data");
                    continue;
                }
                Err(_) => {
                    error!("Frame decode error");
                    return Err(anyhow::anyhow!("decode error"));
                }
            }
        }
        Ok::<(), anyhow::Error>(())
    }).await??;

    info!("Stream handling completed");
    Ok(())
}

async fn handle_request(
    env: Envelope<Request>,
    user_store: UserStore,
) -> Result<Response> {
    match env.payload {
        Request::Register { username, password } => {
            if username.len() < 3 || username.len() > 50 {
                return Ok(Response::AuthFailure { 
                    reason: "Username must be 3-50 characters".into() 
                });
            }
            
            if password.len() < 8 {
                return Ok(Response::AuthFailure { 
                    reason: "Password must be at least 8 characters".into() 
                });
            }

            let mut store = user_store.write().await;
            
            if store.contains_key(&username) {
                return Ok(Response::AuthFailure { 
                    reason: "Username already exists".into() 
                });
            }

            // In production: hash password with bcrypt/argon2
            let token = format!("token_{}_{}", username, "dummy_hash");
            
            store.insert(username.clone(), UserData {
                user_id: username.clone(),
                todos: Vec::new(),
                next_id: 1,
            });

            info!("User registered: {}", username);
            Ok(Response::AuthSuccess { token, user_id: username })
        }

        Request::Login { username, password } => {
            let store = user_store.read().await;
            
            // In production: verify hashed password
            if store.contains_key(&username) {
                let token = format!("token_{}_{}", username, "dummy_hash");
                info!("User logged in: {}", username);
                Ok(Response::AuthSuccess { token, user_id: username })
            } else {
                Ok(Response::AuthFailure { 
                    reason: "Invalid credentials".into() 
                })
            }
        }

        Request::Ping => {
            Ok(Response::Pong)
        }

        // Todo operations require authentication
        Request::Create { title } => {
            let auth_token = env.auth_token.ok_or_else(|| 
                anyhow::anyhow!("authentication required"))?;
            
            let user_id = extract_user_from_token(&auth_token)?;
            
            if title.is_empty() || title.len() > 256 {
                return Ok(Response::Error("Invalid title length".into()));
            }

            let mut store = user_store.write().await;
            
            // Create user if doesn't exist (for demo purposes)
            if !store.contains_key(&user_id) {
                store.insert(user_id.clone(), UserData {
                    user_id: user_id.clone(),
                    todos: Vec::new(),
                    next_id: 1,
                });
            }
            
            let user_data = store.get_mut(&user_id).unwrap();

            if user_data.todos.push(Todo {
                id: user_data.next_id,
                title,
                completed: false,
            }).is_err() {
                return Ok(Response::Error("Todo limit reached".into()));
            }

            user_data.next_id += 1;
            info!("Todo created for user: {}", user_id);
            Ok(Response::Ack)
        }

        Request::List { limit } => {
            let auth_token = env.auth_token.ok_or_else(|| 
                anyhow::anyhow!("authentication required"))?;
            
            let user_id = extract_user_from_token(&auth_token)?;
            let store = user_store.read().await;
            
            if let Some(user_data) = store.get(&user_id) {
                let limit = limit.clamp(1, 32);
                let mut out: Vec<Todo, 32> = Vec::new();
                for t in user_data.todos.iter().take(limit as usize) {
                    let _ = out.push(t.clone());
                }
                Ok(Response::Todos(out))
            } else {
                Ok(Response::Todos(Vec::new()))
            }
        }

        Request::Update { id, title, completed } => {
            let auth_token = env.auth_token.ok_or_else(|| 
                anyhow::anyhow!("authentication required"))?;
            
            let user_id = extract_user_from_token(&auth_token)?;
            let mut store = user_store.write().await;
            
            if let Some(user_data) = store.get_mut(&user_id) {
                if let Some(todo) = user_data.todos.iter_mut().find(|t| t.id == id) {
                    if let Some(new_title) = title {
                        if !new_title.is_empty() && new_title.len() <= 256 {
                            todo.title = new_title;
                        }
                    }
                    if let Some(new_completed) = completed {
                        todo.completed = new_completed;
                    }
                    Ok(Response::Ack)
                } else {
                    Ok(Response::Error("Todo not found".into()))
                }
            } else {
                Ok(Response::Error("User not found".into()))
            }
        }

        Request::Delete { id } => {
            let auth_token = env.auth_token.ok_or_else(|| 
                anyhow::anyhow!("authentication required"))?;
            
            let user_id = extract_user_from_token(&auth_token)?;
            let mut store = user_store.write().await;
            
            if let Some(user_data) = store.get_mut(&user_id) {
                if let Some(pos) = user_data.todos.iter().position(|t| t.id == id) {
                    user_data.todos.swap_remove(pos);
                    Ok(Response::Ack)
                } else {
                    Ok(Response::Error("Todo not found".into()))
                }
            } else {
                Ok(Response::Error("User not found".into()))
            }
        }

        Request::Sync => {
            let auth_token = env.auth_token.ok_or_else(|| 
                anyhow::anyhow!("authentication required"))?;
            
            let user_id = extract_user_from_token(&auth_token)?;
            let store = user_store.read().await;
            
            if let Some(user_data) = store.get(&user_id) {
                let mut out: Vec<Todo, 32> = Vec::new();
                for t in user_data.todos.iter() {
                    if out.push(t.clone()).is_err() {
                        break;
                    }
                }
                Ok(Response::Todos(out))
            } else {
                Ok(Response::Todos(Vec::new()))
            }
        }
    }
}

fn extract_user_from_token(token: &str) -> Result<String> {
    // Extract username from token format "token_{username}_{hash}"
    if let Some(rest) = token.strip_prefix("token_") {
        if let Some(username) = rest.split('_').next() {
            if !username.is_empty() {
                return Ok(username.to_string());
            }
        }
    }
    Err(anyhow::anyhow!("invalid token format"))
}

fn encode_frame(payload: &[u8]) -> Bytes {
    let mut buf = BytesMut::with_capacity(LEN_SIZE + payload.len());
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(payload);
    buf.freeze()
}

fn try_decode_frame(buf: &mut BytesMut) -> Result<Option<Bytes>, ()> {
    if buf.len() < LEN_SIZE {
        return Ok(None);
    }

    let len = u32::from_le_bytes(buf[..LEN_SIZE].try_into().unwrap()) as usize;
    
    if len > MAX_FRAME_SIZE {
        return Err(());
    }

    if buf.len() < LEN_SIZE + len {
        return Ok(None);
    }

    buf.advance(LEN_SIZE);
    Ok(Some(buf.split_to(len).freeze()))
}
