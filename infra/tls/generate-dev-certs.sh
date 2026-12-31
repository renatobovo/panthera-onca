#!/usr/bin/env bash
# Generates local development/lab CA, server certificate, and client mTLS certificate.
# NEVER use self-signed dev certificates in production — replace with your corporate PKI / ACME / HSM CA.
set -euo pipefail

OUT_DIR="${1:-./infra/tls/certs}"
DAYS="${DAYS:-365}"
mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"

echo "Generating Panthera onca local CA & TLS 1.3/mTLS lab certificates in $OUT_DIR ..."

openssl genrsa -out "$OUT_DIR/ca.key" 4096
openssl req -x509 -new -nodes -key "$OUT_DIR/ca.key" -sha256 -days "$DAYS" \
  -subj "/CN=Panthera-onca-Lab-CA/O=Panthera-Security/C=BR" \
  -out "$OUT_DIR/ca.crt"

cat > "$OUT_DIR/server.ext" <<EOF
authorityKeyIdentifier=keyid,issuer
basicConstraints=CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names
[alt_names]
DNS.1 = localhost
DNS.2 = panthera.internal
IP.1 = 127.0.0.1
EOF

openssl genrsa -out "$OUT_DIR/server.key" 4096
openssl req -new -key "$OUT_DIR/server.key" \
  -subj "/CN=panthera.internal/O=Panthera-Security/C=BR" \
  -out "$OUT_DIR/server.csr"
openssl x509 -req -in "$OUT_DIR/server.csr" -CA "$OUT_DIR/ca.crt" -CAkey "$OUT_DIR/ca.key" \
  -CAcreateserial -out "$OUT_DIR/server.crt" -days "$DAYS" -sha256 -extfile "$OUT_DIR/server.ext"

cat > "$OUT_DIR/client.ext" <<EOF
authorityKeyIdentifier=keyid,issuer
basicConstraints=CA:FALSE
keyUsage = digitalSignature
extendedKeyUsage = clientAuth
EOF

openssl genrsa -out "$OUT_DIR/client.key" 4096
openssl req -new -key "$OUT_DIR/client.key" \
  -subj "/CN=panthera-sensor-01/O=Panthera-Security/C=BR" \
  -out "$OUT_DIR/client.csr"
openssl x509 -req -in "$OUT_DIR/client.csr" -CA "$OUT_DIR/ca.crt" -CAkey "$OUT_DIR/ca.key" \
  -CAcreateserial -out "$OUT_DIR/client.crt" -days "$DAYS" -sha256 -extfile "$OUT_DIR/client.ext"

rm -f "$OUT_DIR"/*.csr "$OUT_DIR"/*.ext "$OUT_DIR"/*.srl
chmod 600 "$OUT_DIR"/*.key
chmod 644 "$OUT_DIR"/*.crt
echo "Done! Certificates created (server.crt/key, client.crt/key, ca.crt). Keep *.key files out of git."
