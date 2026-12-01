#!/usr/bin/env bash
# IOC known-bad address scenario (intel engine, check_connect).
#
# Opens a TCP connection to an address on the IOC feed (rules/ioc/lab.txt): 203.0.113.10, an
# RFC 5737 documentation address that never routes, so the SYN reaches no real host. The agent
# matches the connect(2) destination against the feed and raises an IOC finding (Medium). An IOC
# match is reported, never acted on.
#
# See crates/intel/src/matcher.rs (check_connect) and rules/ioc/lab.txt.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/ioc-known-bad-connect.sh
#   3) expected in terminal A: IOC — connection to address 203.0.113.10, feed "lab"

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

DEST=203.0.113.10
PORT=443

say "Connecting to the listed address $DEST:$PORT (RFC 5737 documentation range, never routes)..."
# -w1: the connect times out after a second. The sys_enter_connect tracepoint has already
# captured the destination by then, which is all the match needs; it does not wait for the
# connection to establish (it never will).
nc -w1 "$DEST" "$PORT" </dev/null >/dev/null 2>&1 || true
say "  connection attempted"

done_msg "the IOC finding"
