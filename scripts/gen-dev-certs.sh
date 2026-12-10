#!/usr/bin/env bash
# Optional openssl path for QUIC demos. Prefer rcgen via dodo-core::quic_tls in tests/runtime.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${ROOT}/dev-certs"
mkdir -p "$OUT"
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "${OUT}/key.pem" \
  -out "${OUT}/cert.pem" \
  -days 365 \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
echo "wrote ${OUT}/cert.pem and ${OUT}/key.pem"
