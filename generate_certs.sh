#!/bin/bash

# Generate a self-signed certificate for QUIC development
# This creates cert.pem and key.pem files

echo "Generating private key..."
openssl genrsa -out key.pem 2048

echo "Generating self-signed certificate..."
openssl req -new -x509 -key key.pem -out cert.pem -days 365 \
  -subj "/C=US/ST=State/L=City/O=Organization/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -sha256

echo ""
echo "Generated cert.pem and key.pem"
echo "These are self-signed certificates for development only"
echo ""
echo "Certificate info:"
openssl x509 -in cert.pem -text -noout | grep -A1 "Subject:"