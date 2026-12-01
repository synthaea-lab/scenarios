#!/usr/bin/env bash
# Firewall flush scenario (T1562.004): `iptables -F`, in a network namespace of its own.
#
# An intruder with root empties the local firewall rules to reach or be reached from where
# they were blocked. The Sigma rule rules/sigma/linux/firewall_flush.yml fires on the
# exec of iptables with a flush flag.
#
# Safety: the command runs under `unshare --net`, in a new network namespace that starts
# with its own empty rule set and disappears when iptables exits. The host's rules are
# never read or changed.
#
# Exactly one alert: one exec of iptables.
#
# Not covered here: ip6tables, the -X and -Z flags, `nft flush ruleset`, and a firewall
# stopped through its service.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: sudo ./scenarios/linux/firewall-flush.sh
#   3) expected in terminal A:
#      T1562.004 - Local firewall rules flushed with iptables

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_root "it creates a network namespace"
require_command unshare
require_command iptables

say "Flushing the firewall rules of a throwaway network namespace (T1562.004)..."
unshare --net -- iptables -F

done_msg "the T1562.004 alert"
