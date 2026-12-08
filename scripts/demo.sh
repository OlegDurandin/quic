#!/usr/bin/env bash
# Starts the test HTTP/3 origin and the bridge, runs curl over HTTP/1.1 and
# HTTP/2 (plain, direct TLS and CONNECT), then shows proof of QUIC/UDP use.
set -euo pipefail
cd "$(dirname "$0")/.."

BIN=target/release/quic-bridge
cargo build --release --quiet
[ -f certs/ca.pem ] || "$BIN" gen-certs --out certs --domain test.local

LOG=$(mktemp -d)
"$BIN" origin --listen 127.0.0.1:4433 >"$LOG/origin.log" 2>&1 & ORIGIN=$!
"$BIN" run --config config.toml >"$LOG/bridge.log" 2>&1 & BRIDGE=$!
trap 'kill $ORIGIN $BRIDGE 2>/dev/null || true' EXIT
for _ in $(seq 50); do curl -s -o /dev/null http://127.0.0.1:8443/__bridge/metrics 2>/dev/null && break; sleep 0.1; done

B=127.0.0.1:8443
set -x
curl -sS --http1.1 -x http://$B http://test.local/
curl -sS --http2-prior-knowledge -H 'Host: test.local' http://$B/
curl -sS --http1.1 --cacert certs/ca.pem --resolve test.local:8443:127.0.0.1 https://test.local:8443/
curl -sS --http2   --cacert certs/ca.pem --resolve test.local:8443:127.0.0.1 https://test.local:8443/
curl -sS --http2   --cacert certs/ca.pem -x http://$B https://test.local/
curl -sS --http1.1 -x http://$B -X POST --data-binary 'posted body' http://test.local/echo; echo
curl -sS -o /dev/null -w '%{http_code} %{size_download} bytes\n' --http2-prior-knowledge -H 'Host: test.local' "http://$B/large?bytes=10485760"
curl -sS -o /dev/null -w 'non-allow-listed: %{http_code}\n' -x http://$B http://example.com/ || true
set +x

echo "--- origin sockets: UDP only, nothing on TCP, so every byte above came over QUIC ---"
lsof -nP -a -p "$ORIGIN" -i 2>/dev/null
echo "--- bridge sockets: TCP listener + UDP (QUIC) client sockets, no TCP to :4433 ---"
lsof -nP -a -p "$BRIDGE" -i 2>/dev/null | awk 'NR==1 || /UDP|:4433|LISTEN/'
echo "(packet-level check: sudo tcpdump -ni lo0 udp port 4433   # Linux: -i lo)"
echo "--- bridge metrics ---"
curl -s http://$B/__bridge/metrics | grep -E 'quic|udp'
echo "--- per-request diagnostics (bridge log) ---"
grep -E 'QUIC connection established|request finished' "$LOG/bridge.log" | tail -5
