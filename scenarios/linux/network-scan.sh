#!/usr/bin/env bash
# Network service discovery scenario (T1046): a horizontal sweep, then a vertical port scan.
#
# An intruder maps what it can reach before it moves: one port across many hosts (a worm or a
# spreader looking for the next victim), then many ports on one host (a connect scan of a
# target). Both run from this script's own shell through bash's /dev/tcp redirection, the
# living-off-the-land scanner that needs no nmap or nc on the box.
#
# The agent's two scan rules (crates/rules/src/network_state.rs) count connect(2) attempts per
# process, whether or not the connection succeeds, 20 distinct values in 10 s:
#   - SCAN-SPREAD (T1046/T1210): distinct destinations on one port. The sweep covers
#     127.0.0.2 to 127.0.0.31 on one port; every address in 127.0.0.0/8 is local, refuses at
#     once and leaves the machine.
#   - SCAN-VERTICAL (T1046): distinct ports on one destination. The rule does not count
#     loopback destinations, so the scan targets this machine's own address on the default
#     route: the kernel still delivers it locally, and every closed port refuses at once.
#
# Why the scan runs in this script's shell and not in a `bash -c` child: a command line that
# names /dev/tcp is the reverse-shell pattern of the Sigma rule reverse_shell.yml, which would
# add a critical alert that is not the behavior under test. Each probe is a redirection on the
# `:` builtin, so no process is forked per connection and every attempt has one pid.
#
# Not covered here: a UDP scan, a scan slower than 20 targets in 10 s, a scan spread over
# several processes, and a scan of other hosts on the network.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/network-scan.sh
#   3) expected in terminal A:
#      T1046/T1210 - contacted 30 distinct destinations on port 8445 in 10s
#      T1046 - contacted 30 distinct ports on <this machine's address> in 10s

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

readonly SWEEP_PORT=8445
readonly SWEEP_FIRST_HOST=2
readonly SWEEP_LAST_HOST=31
readonly SCAN_FIRST_PORT=20001
readonly SCAN_LAST_PORT=20030

require_command ip "iproute2"

# own_address — print the source address this machine uses for its default route,
# falling back to the first non-loopback global IPv4 address on isolated hosts.
own_address() {
    local addr
    addr=$(ip -4 route get 192.0.2.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p') || true
    if [ -z "$addr" ]; then
        addr=$(ip -4 -o addr show scope global 2>/dev/null | awk '{split($4, a, "/"); print a[1]; exit}') || true
    fi
    printf '%s\n' "$addr"
}

# probe HOST PORT — attempt one TCP connection from this shell; a refusal is the expected
# outcome, so the result is ignored.
probe() {
    { : <>"/dev/tcp/$1/$2"; } 2>/dev/null || true
}

TARGET=$(own_address)
[ -n "$TARGET" ] || die_precondition "no non-loopback IPv4 address on this machine to scan"

say "Sweeping 127.0.0.$SWEEP_FIRST_HOST-$SWEEP_LAST_HOST on port $SWEEP_PORT (T1046/T1210)..."
for host in $(seq "$SWEEP_FIRST_HOST" "$SWEEP_LAST_HOST"); do
    probe "127.0.0.$host" "$SWEEP_PORT"
done

say "Scanning ports $SCAN_FIRST_PORT-$SCAN_LAST_PORT on $TARGET (T1046)..."
for port in $(seq "$SCAN_FIRST_PORT" "$SCAN_LAST_PORT"); do
    probe "$TARGET" "$port"
done

done_msg "one T1046/T1210 alert and one T1046 alert"
