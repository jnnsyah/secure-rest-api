#!/usr/bin/env bash
# Script to generate Self-Signed TLS Certificate with Subject Alternative Name (SAN) IP
# Usage: ./scripts/generate_cert.sh <IP_PUBLIC_VM_1>

set -e

IP_ADDR=$1

if [ -z "$IP_ADDR" ]; then
    echo "Usage: $0 <IP_PUBLIC_VM_1>"
    echo "Example: $0 54.255.12.34"
    exit 1
fi

CERTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../nginx/certs" && pwd)"
mkdir -p "$CERTS_DIR"

KEY_FILE="$CERTS_DIR/server.key"
CRT_FILE="$CERTS_DIR/server.crt"

echo "Generating RSA 2048-bit Private Key and Self-Signed Certificate..."
echo "Target IP SAN: $IP_ADDR and 127.0.0.1"

openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
  -keyout "$KEY_FILE" -out "$CRT_FILE" \
  -subj "/CN=secure-api" -addext "subjectAltName=IP:$IP_ADDR,IP:127.0.0.1"

chmod 600 "$KEY_FILE"
chmod 644 "$CRT_FILE"

echo "Certificate successfully generated:"
echo " - Key : $KEY_FILE"
echo " - Cert: $CRT_FILE"
