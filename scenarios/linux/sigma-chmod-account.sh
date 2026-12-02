#!/usr/bin/env bash
# chmod under /tmp and local account discovery: two Sigma rules (rules chmod_sensitive_dirs,
# local_account_discovery).
#
# Safety: every command is harmless and runs for real. chmod changes the mode of a file the
# script creates in its own work directory under /tmp; getent and cat only read the account
# database. No root needed.
#
# Expected: see the sidecar.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/sigma-chmod-account.sh
#   3) expected in terminal A: the titles of the two rules

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

for tool in chmod getent cat; do
    require_command "$tool"
done

make_workdir WORK /tmp synthaea-scenario-chmodacct-
: > "$WORK/payload"

run() {
    say "  $1"
    shift
    "$@" </dev/null >/dev/null 2>&1 || true
}

say "Running chmod under /tmp and the account reads..."
run "chmod +x on a file under /tmp (T1222.002)" chmod +x "$WORK/payload"
run "getent passwd (T1087.001)" getent passwd root
run "cat /etc/passwd (T1087.001)" cat /etc/passwd

done_msg "one chmod alert and two account discovery alerts (see sigma-chmod-account.yaml)"
