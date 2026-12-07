#!/usr/bin/env bash
# Kernel thread name masquerade (T1036.004): a program started with an argv[0] shaped like a
# kernel thread ([kworker/0:2], through bash's exec -a), then a copy of /bin/true itself named
# kworker. Kernel threads never come from an exec, so ps shows the first as a kernel thread while it
# is an ordinary process. The Sigma rule kernel_thread_name_exec of rules/sigma/linux fires on
# each. A run of the test program `[ -f ... ]`, whose argv[0] is a bare bracket, must stay quiet.
#
# Both programs run from a hidden work directory under the home directory (not /tmp, whose exec
# rule would fire on each).
#
# Safety: the copies are /bin/sleep (one second) and /bin/true; the work directory is removed on
# exit.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/kernel-thread-name.sh
#   3) expected in terminal A: T1036.004 x2 alerts

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

[ -x /bin/sleep ] || die_precondition "/bin/sleep not found"
[ -x /bin/true ] || die_precondition "/bin/true not found"
[ -n "${HOME:-}" ] && [ -d "$HOME" ] || die_precondition "HOME is not a directory"
[ -x "/usr/bin/[" ] || die_precondition "/usr/bin/[ not found"

make_workdir WORK "$HOME" .synthaea-scenario-kthread-
cp /bin/sleep "$WORK/sleep"
cp /bin/true "$WORK/kworker"

say "Starting a program under a kernel thread name with exec -a (T1036.004)..."
bash -c 'exec -a "[kworker/0:2]" "$1" 1' _ "$WORK/sleep" </dev/null >/dev/null 2>&1 || true

say "Starting a binary named kworker (T1036.004)..."
"$WORK/kworker" </dev/null >/dev/null 2>&1 || true

say "Running the test program, whose argv[0] is a bare bracket (must stay quiet)..."
bash -c 'exec -a "[" "$1" -f /etc/os-release "]"' _ "/usr/bin/[" </dev/null >/dev/null 2>&1 || true

done_msg "T1036.004 x2 alerts"
