#!/usr/bin/env bash
# Start the HTTP/3 CONNECT gateway and the bridge (config.gateway.toml) on
# this machine. Ctrl+C stops both.
set -euo pipefail
cd "$(dirname "$0")/.."

BIN=target/release/quic-bridge
cargo build --release --quiet
[ -f certs/origin.pem ] || "$BIN" gen-certs --out certs --domain test.local

# Shared secret between bridge and gateway; kept in a 0600 file, never logged.
TOKEN_FILE=certs/gateway-token
if [ -z "${QUIC_BRIDGE_GATEWAY_TOKEN:-}" ]; then
  if [ ! -s "$TOKEN_FILE" ]; then
    (umask 077; openssl rand -hex 24 > "$TOKEN_FILE")
  fi
  QUIC_BRIDGE_GATEWAY_TOKEN=$(cat "$TOKEN_FILE")
fi
export QUIC_BRIDGE_GATEWAY_TOKEN

"$BIN" gateway --listen 127.0.0.1:4434 --cert certs/origin.pem --key certs/origin-key.pem & GW=$!
trap 'kill $GW 2>/dev/null || true' EXIT
sleep 0.3
echo "gateway: UDP 127.0.0.1:4434   bridge: TCP 127.0.0.1:8444"
echo "next:    CONFIG=config.gateway.toml scripts/chrome.sh https://chatgpt.com/"
"$BIN" run --config config.gateway.toml
