#!/usr/bin/env bash
# Browser spawning a shell (T1189, T1059.004): a process named firefox runs `sh`.
#
# A drive-by exploit that gets code running in a browser usually ends by starting a shell
# from it. The Sigma rule rules/sigma/linux/browser_spawned_shell.yml fires on the exec of
# a shell whose parent image is a browser (firefox, chrome, chromium, brave, msedge...).
#
# Safety: no browser runs. The "browser" is a copy of the shell, in a work directory under
# $HOME, named firefox, and what it starts is `sh -c true`. The work directory is not under
# /tmp, so susp_tmp_exec does not fire on the copy. Nothing else is touched.
#
# The inner shell is wrapped in a subshell because bash and dash exec a `-c` body that is
# one simple command in place instead of forking, which would leave the child's parent on
# this script, not on the fake browser (see make_fake_webserver in lib/common.sh).
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/browser-spawned-shell.sh
#   3) expected in terminal A:
#      T1189/T1059.004 - Browser spawned a shell

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

[ -n "${HOME:-}" ] && [ -d "$HOME" ] || die_precondition "HOME is not a directory"

make_workdir WORK "$HOME" .synthaea-scenario-browser-
make_fake_webserver "$WORK/firefox"

say "Having a copy of the shell named firefox start a shell (T1189, T1059.004)..."
"$WORK/firefox" -c '(/bin/sh -c "true")'

done_msg "the browser-spawned shell alert"
