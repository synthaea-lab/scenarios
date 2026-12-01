#!/usr/bin/env bash
# Defense evasion and impact command lines (rules#11 batch 2, rules#12): twelve Sigma rules.
#
# rules/sigma/linux holds one rule per command below: syslog removed, `chattr -i`, UFW
# disabled, firewalld stopped, Kaspersky stopped, sleep targets masked, /proc remounted
# with hidepid, miner arguments, an offensive tool started, a user added to the root
# group, `bpftrace --unsafe` and `auditctl -D`. Each one keys on the image name and the
# command line of one exec.
#
# Safety: every one of these commands, run for real, changes the host (it deletes a log,
# stops a firewall, hides processes, clears the audit rules...). The scenario therefore
# runs stand-ins: copies of /bin/true named after each tool, in a work directory under
# $HOME. The exec event carries the image name and the command line the rule reads, and
# the stand-in does nothing. No root needed. The work directory is not under /tmp, so
# susp_tmp_exec does not fire on every stand-in.
#
# Expected: one alert per rule, see the sidecar.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/sigma-evasion-impact.sh
#   3) expected in terminal A: the titles of the twelve rules

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

[ -x /bin/true ] || die_precondition "/bin/true not found"
[ -n "${HOME:-}" ] && [ -d "$HOME" ] || die_precondition "HOME is not a directory"

make_workdir WORK "$HOME" .synthaea-scenario-evasion-
for tool in rm chattr ufw systemctl mount worker nuclei usermod bpftrace auditctl; do
    cp /bin/true "$WORK/$tool"
done

# Stand-in commands. Their output is dropped and their status ignored: the exec is the
# behaviour the rules key on.
run() {
    say "  $1"
    shift
    "$@" </dev/null >/dev/null 2>&1 || true
}

say "Running the defense evasion and impact command lines through stand-ins..."
run "syslog removed (T1070.002)"         "$WORK/rm" -f /var/log/syslog
run "immutable flag removed (T1222.002)" "$WORK/chattr" -i /etc/resolv.conf
run "UFW disabled (T1562.004)"           "$WORK/ufw" disable
run "firewalld stopped (T1562.001)"      "$WORK/systemctl" stop firewalld
run "Kaspersky stopped (T1562.001)"      "$WORK/systemctl" stop kesl
run "sleep targets masked (T1653)"       "$WORK/systemctl" mask suspend.target
run "/proc with hidepid (T1564)"         "$WORK/mount" -o remount,hidepid=2 /proc
run "miner arguments (T1496)"            "$WORK/worker" --cpu-priority=5 --donate-level=0
run "offensive tool (T1588.002)"         "$WORK/nuclei" -version
run "user added to root (T1098)"         "$WORK/usermod" -aG root synthaea-nouser
run "bpftrace --unsafe (T1059.004)"      "$WORK/bpftrace" --unsafe -e 'BEGIN { exit(); }'
run "audit rules deleted (T1562.001)"    "$WORK/auditctl" -D

done_msg "one alert per rule, twelve rules (see sigma-evasion-impact.yaml)"
