#!/usr/bin/env bash
# Audit evasion, credential and archive command lines: four older Sigma rules.
#
# rules/sigma/linux holds one rule per command below: audit collection switched off with
# `auditctl -e 0` (audit_collection_disabled), the audit daemon masked and stopped with
# `systemctl mask --now auditd` (audit_service_masked_now), `unshadow /etc/passwd
# /etc/shadow` (unshadow_live_password_databases) and a passworded 7z archive of SSH
# keys (passworded_home_archive). Each one keys on the image name and the command line of
# one exec.
#
# Safety: every one of these commands, run for real, changes or reads the host (it stops
# the audit daemon, merges the password hashes, packs private keys). The scenario
# therefore runs stand-ins: copies of /bin/true named after each tool, in a work directory
# under $HOME. The exec event carries the image name and the command line the rules read,
# and the stand-in does nothing and opens none of the files named on its command line. No
# root needed. The work directory is not under /tmp, so susp_tmp_exec does not fire on
# every stand-in.
#
# Expected: one alert per rule, see the sidecar.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/sigma-audit-cred-archive.sh
#   3) expected in terminal A: the titles of the four rules

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

[ -x /bin/true ] || die_precondition "/bin/true not found"
[ -n "${HOME:-}" ] && [ -d "$HOME" ] || die_precondition "HOME is not a directory"

make_workdir WORK "$HOME" .synthaea-scenario-auditcred-
for tool in auditctl systemctl unshadow 7z; do
    cp /bin/true "$WORK/$tool"
done

# Stand-in commands. Their output is dropped and their status ignored: the exec is the
# behaviour the rules key on.
run() {
    say "  $1"
    shift
    "$@" </dev/null >/dev/null 2>&1 || true
}

say "Running the audit, credential and archive command lines through stand-ins..."
run "audit collection disabled (T1562.001)" "$WORK/auditctl" -e 0
run "audit daemon masked (T1562.001)"       "$WORK/systemctl" mask --now auditd
run "unshadow (T1003.008)"                  "$WORK/unshadow" /etc/passwd /etc/shadow
run "passworded SSH archive (T1560.001)"    "$WORK/7z" a -pSYNTHAEA "$WORK/keys.7z" "$HOME/.ssh/id_synthaea"

done_msg "one alert per rule, four rules (see sigma-audit-cred-archive.yaml)"
