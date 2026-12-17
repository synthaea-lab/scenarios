#!/usr/bin/env bash
# A port scan with nmap (T1046, Network Service Discovery) of this machine's own address.
#
# `network-scan` does it with a bash loop on /dev/tcp. A real intruder brings a scanner: nmap
# connect-scans a port range and then probes service banners (-sV) on what it found. The
# process is a known tool, so the command line is as telling as the traffic.
#
# The agent's vertical-scan rule (SCAN-VERTICAL, crates/rules/src/network_state.rs) does not
# count loopback destinations, so the scan targets the address of this machine's default route:
# the kernel still delivers it locally and every closed port refuses at once. Nothing leaves the
# host. -sT (connect scan) needs no privilege and sends no raw packets.
#
# A listener opened on a loopback port is only there so that the banner probe has something to
# connect to; it is stopped on exit.
#
# Not covered here: a SYN scan (raw sockets), a UDP scan, a scan slower than the rule's window,
# and a scan of other hosts on the network.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/nmap-scan.sh
#   3) expected in terminal A: T1046 (SCAN-VERTICAL) naming this machine's address

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_command nmap "nmap"
require_command nc
require_command ip "iproute2"

TARGET=$(ip -4 route get 192.0.2.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p') || true
if [ -z "$TARGET" ]; then
    TARGET=$(ip -4 -o addr show scope global 2>/dev/null | awk '{split($4, a, "/"); print a[1]; exit}') || true
fi
[ -n "$TARGET" ] || die_precondition "no non-loopback IPv4 address on this machine to scan"

PORT=18080
# shellcheck disable=SC2016  # $1 is the inner bash's positional parameter
start_loopback_listener 'while true; do nc -l 127.0.0.1 "$1" </dev/null >/dev/null 2>&1 || sleep 1; done' "$PORT"
sleep 1

say "Scanning ports 1-1024 of $TARGET with nmap -sT, then probing the banner of 127.0.0.1:$PORT (T1046)..."
nmap -sT -Pn -n --max-retries 0 -p 1-1024 "$TARGET" >/dev/null
nmap -sT -sV -Pn -n --max-retries 0 --version-light -p "$PORT" 127.0.0.1 >/dev/null

done_msg "a T1046 alert for the scan of $TARGET"
