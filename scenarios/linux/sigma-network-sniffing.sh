#!/usr/bin/env bash
# Network sniffing scenario (T1040): packet capture tools started on an interface.
#
# An intruder with root captures traffic for credentials sent in clear (FTP, HTTP basic
# authentication, SNMP, Telnet) with whatever capture tool the host has. The Sigma rule
# rules/sigma/linux/network_sniffing.yml fires on tcpdump, tshark, dumpcap or tcpflow started
# on a named interface, and on ngrep given a device.
#
# The tools are stand-ins: copies of /bin/true named tcpdump and ngrep, in a hidden work
# directory under the home directory (not /tmp, whose exec rule would fire too). The rule
# reads the image path and the command line only, so a stand-in is the stimulus a real
# capture would be, and nothing is captured.
#
# Safety: /bin/true ignores its arguments; no interface is opened and no file is written.
#
# Two alerts: one per command line.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/sigma-network-sniffing.sh
#   3) expected in terminal A: two T1040 alerts

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

[ -x /bin/true ] || die_precondition "/bin/true not found"
[ -n "${HOME:-}" ] && [ -d "$HOME" ] || die_precondition "HOME is not a directory"

make_workdir WORK "$HOME" .synthaea-scenario-sniffing-
for tool in tcpdump ngrep; do
    cp /bin/true "$WORK/$tool"
done

say "Starting two capture command lines through stand-ins (T1040)..."
"$WORK/tcpdump" -i eth0 -w "$WORK/ftp.pcap" port 21 </dev/null >/dev/null 2>&1 || true
"$WORK/ngrep" -d eth0 -q -i 'pass|user' port 21 </dev/null >/dev/null 2>&1 || true

done_msg "two T1040 alerts"
