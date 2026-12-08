#!/usr/bin/env bash
# Launch Google Chrome in an isolated profile that sends ONLY the domains
# routed in config.toml through quic-bridge; everything else goes DIRECT.
#
# * gateway routes (mode = "http3_gateway"): plain CONNECT tunnels, TLS stays
#   end-to-end, no certificate flags needed;
# * direct HTTP/3 routes: the bridge terminates TLS, so its certificate is
#   trusted in this profile only, by public-key hash (Chrome shows an
#   "unsupported flag" bar for that; it is expected).
# Nothing is installed into the system keychain; your normal profile is untouched.
#
# Usage: scripts/chrome.sh [URL...]        (the bridge must already be running)
#   CONFIG=path/to/config.toml  PROFILE=dir  CHROME=binary
set -euo pipefail
cd "$(dirname "$0")/.."

CONFIG=${CONFIG:-config.toml}
PROFILE=${PROFILE:-$HOME/.quic-bridge-chrome-profile}
BIN=target/release/quic-bridge
[ -x "$BIN" ] || cargo build --release --quiet

if [ -z "${CHROME:-}" ]; then
  for c in "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
           google-chrome google-chrome-stable chromium chromium-browser; do
    if [ -x "$c" ] || command -v "$c" >/dev/null 2>&1; then CHROME=$c; break; fi
  done
fi
[ -n "${CHROME:-}" ] || { echo "Chrome not found; set CHROME=/path/to/chrome" >&2; exit 1; }

FLAGS=()
while IFS= read -r line; do FLAGS+=("$line"); done < <("$BIN" chrome-flags --config "$CONFIG" 2>/dev/null)
[ ${#FLAGS[@]} -gt 0 ] || { echo "could not build Chrome flags from $CONFIG" >&2; exit 1; }

echo "Chrome profile : $PROFILE"
printf 'Flag           : %.110s\n' "${FLAGS[@]}"

exec "$CHROME" --user-data-dir="$PROFILE" --no-first-run --no-default-browser-check \
  "${FLAGS[@]}" "$@"
