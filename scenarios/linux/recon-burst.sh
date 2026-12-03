#!/usr/bin/env bash
# Discovery burst scenario (T1057/T1082/T1016/T1087): the first commands an intruder runs.
#
# A hands-on intruder, or a linpeas-style script, asks about processes, the system, the
# network and the accounts one after the other. The agent's RECON-BURST rule
# (agent crates/rules/src/recon.rs) counts distinct discovery commands from one lineage:
# six commands spanning three categories inside 30 s make a burst.
#
# Nine commands run here, from this script's shell, across all four categories: ps and
# pgrep (process), uname, hostname and uptime (system), ip addr and ss (network), whoami
# and id (account). Each runs directly, never inside `$(...)`, so all of them share this
# shell as parent: that shell is the lineage the rule counts.
#
# Safety: every command only reads, and its output is thrown away.
#
# Exactly one alert: the rule alerts once per lineage and window, and the whole burst
# fits in one window.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/recon-burst.sh
#   3) expected in terminal A:
#      T1057/T1082/T1016/T1087 - discovery burst

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_command ip "iproute2"
require_command ss "iproute2"

say "Running nine discovery commands in a burst (T1057/T1082/T1016/T1087)..."
ps -ef >/dev/null
pgrep -c bash >/dev/null || true
uname -a >/dev/null
hostname >/dev/null
uptime >/dev/null
ip addr >/dev/null
ss -tln >/dev/null
whoami >/dev/null
id >/dev/null

done_msg "one T1057/T1082/T1016/T1087 alert"
