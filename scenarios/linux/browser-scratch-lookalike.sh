#!/usr/bin/env bash
# A payload written under the name of a browser's own scratch file, by a process that is not the
# browser: the boundary of the correlator's browser exemption (agent policy::is_browser_scratch_file,
# gated on policy::is_trusted_browser_image).
#
# The dropper-chain and staging rules leave /tmp/.org.chromium.Chromium.XXXXXX out of their
# payload-write leg when the writer is the captured Chromium image. The name alone proves
# nothing: here curl, not Chromium, writes a file with exactly that name, so both findings must
# still fire. benign-browser-headless is the other side: the real browser, which must stay silent.
#
# Safety: curl fetches a few bytes from a listener on 127.0.0.1 that the script starts, into a
# file mktemp creates under /tmp with a browser-shaped name; everything is removed on exit.
# No root needed.
#
# Expected: see the sidecar.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/browser-scratch-lookalike.sh
#   3) expected in terminal A: the full dropper chain and its staging half

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

for tool in nc curl mktemp; do
    require_command "$tool"
done

PORT=8080
# mktemp opens the file with O_EXCL and fills XXXXXX with six alphanumerics, the shape Chromium's
# own scratch files have.
OUT_FILE=$(mktemp /tmp/.org.chromium.Chromium.XXXXXX)

add_cleanup rm -f "$OUT_FILE"
# shellcheck disable=SC2016  # $1... are the inner bash's positional parameters
start_loopback_listener '
  resp="HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\npayload"
  while true; do
    printf "$resp" | nc -l -p "$1" -q1 >/dev/null 2>&1 || printf "$resp" | nc -l "$1" >/dev/null 2>&1
  done
' "$PORT"

sleep 1

say "curl -o $OUT_FILE http://127.0.0.1:$PORT/ (exec + connect + write of a browser-shaped name, same pid)..."
curl -s -o "$OUT_FILE" "http://127.0.0.1:$PORT/" || true

say "File written: $OUT_FILE ($( [ -f "$OUT_FILE" ] && wc -c < "$OUT_FILE" || echo 0) bytes)"
done_msg "the full dropper chain and its staging half (see browser-scratch-lookalike.yaml)"
