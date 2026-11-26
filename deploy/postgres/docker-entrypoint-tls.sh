#!/usr/bin/env bash
set -euo pipefail
umask 077

CERT_DIR="/var/lib/postgresql/certs"
CERT_FILE="${CERT_DIR}/server.crt"
KEY_FILE="${CERT_DIR}/server.key"

if [[ -L "$CERT_FILE" || -L "$KEY_FILE" ]]; then
  echo "ERROR: refusing symlink TLS certificate or key in $CERT_DIR" >&2
  exit 1
fi

if [[ ! -s "$CERT_FILE" || ! -s "$KEY_FILE" ]]; then
  if ! command -v openssl >/dev/null 2>&1; then
    (command -v apk >/dev/null 2>&1 && apk add --no-cache openssl >/dev/null) || true
  fi
  if ! command -v openssl >/dev/null 2>&1; then
    echo "ERROR: openssl unavailable offline; bake openssl or mount /var/lib/postgresql/certs" >&2
    exit 1
  fi
  install -d -o postgres -g postgres -m 0700 "$CERT_DIR"
  openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
    -subj "/CN=postgres" \
    -addext "subjectAltName=DNS:postgres,DNS:localhost,IP:127.0.0.1" \
    -keyout "$KEY_FILE" \
    -out "$CERT_FILE" >/dev/null 2>&1 || {
      echo "ERROR: openssl failed generating TLS certs in $CERT_DIR" >&2
      exit 1
    }
  chown postgres:postgres "$CERT_FILE" "$KEY_FILE"
  chmod 0600 "$KEY_FILE"
  chmod 0644 "$CERT_FILE"
fi

exec docker-entrypoint.sh postgres \
  -c ssl=on \
  -c ssl_cert_file="$CERT_FILE" \
  -c ssl_key_file="$KEY_FILE"
