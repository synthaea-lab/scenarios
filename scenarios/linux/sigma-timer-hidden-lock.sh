#!/usr/bin/env bash
# Timer persistence, hidden payload and lock-out scenario: an intruder schedules its payload on a
# transient systemd timer (T1053.006), runs it from a dot-named directory under /tmp so a plain
# ls misses it (T1564.001), then locks an administrator out (T1531). The Sigma rules of
# rules/sigma/linux (systemd_run_timer, hidden_temp_exec, account_locked) fire on these command
# lines; the run from /tmp also fires susp_tmp_exec.
#
# systemd-run, passwd, usermod and chage are stand-ins: copies of /bin/true under those names in
# a hidden work directory under the home directory (not /tmp, whose exec rule would fire on each).
# The rules read the image path and the command line only, so a stand-in is the stimulus the
# real program would be. The hidden payload is a copy of /bin/true too, in its own dot-named
# directory under /tmp.
#
# Safety: /bin/true ignores its arguments, so no timer is created and no account is touched; both
# work directories are removed on exit.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/sigma-timer-hidden-lock.sh
#   3) expected in terminal A: T1053.006, T1564.001, T1059/T1036 and T1531 x3 alerts

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

[ -x /bin/true ] || die_precondition "/bin/true not found"
[ -n "${HOME:-}" ] && [ -d "$HOME" ] || die_precondition "HOME is not a directory"

make_workdir WORK "$HOME" .synthaea-scenario-timer-
for tool in systemd-run passwd usermod chage; do
    cp /bin/true "$WORK/$tool"
done
make_workdir HIDDEN /tmp .synthaea-scenario-hidden-
cp /bin/true "$HIDDEN/kworker"

say "Scheduling a payload on a transient systemd timer through a stand-in (T1053.006)..."
"$WORK/systemd-run" --user --on-calendar='*:0/5' "$HIDDEN/kworker" </dev/null >/dev/null 2>&1 || true

say "Running the payload from a hidden directory under /tmp (T1564.001)..."
"$HIDDEN/kworker" </dev/null >/dev/null 2>&1 || true

say "Locking an administrator out through stand-ins (T1531)..."
"$WORK/passwd" -l admin </dev/null >/dev/null 2>&1 || true
"$WORK/usermod" -L admin </dev/null >/dev/null 2>&1 || true
"$WORK/chage" -E 0 admin </dev/null >/dev/null 2>&1 || true

done_msg "T1053.006, T1564.001, T1059/T1036 and T1531 x3 alerts"
