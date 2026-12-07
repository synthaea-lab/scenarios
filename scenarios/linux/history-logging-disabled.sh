#!/usr/bin/env bash
# Shell history logging disabled (T1562.003): the way intruders open a one-liner or a dropper so
# the commands that follow never reach the history file. bash -c with unset HISTFILE, sh -c
# pointing HISTFILE at /dev/null, and a history file replaced by a symlink to /dev/null with ln.
# The Sigma rule history_logging_disabled of rules/sigma/linux fires on each. A bash -c that only
# resizes its history (HISTSIZE=10000) must stay quiet.
#
# Safety: the shells run true after the history change; the symlinked .bash_history is a
# throwaway one in a work directory under the home directory (not /tmp, whose exec rule would
# fire), never the user's own history file. The work directory is removed on exit.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/history-logging-disabled.sh
#   3) expected in terminal A: T1562.003 x3 alerts

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

command -v ln >/dev/null 2>&1 || die_precondition "ln not found"
[ -x /bin/sh ] || die_precondition "/bin/sh not found"
[ -n "${HOME:-}" ] && [ -d "$HOME" ] || die_precondition "HOME is not a directory"

make_workdir WORK "$HOME" .synthaea-scenario-histoff-

say "Starting shells with history logging turned off (T1562.003)..."
bash -c 'unset HISTFILE; true' </dev/null >/dev/null 2>&1 || true
/bin/sh -c 'export HISTFILE=/dev/null; true' </dev/null >/dev/null 2>&1 || true

say "Replacing a throwaway history file with a symlink to /dev/null (T1562.003)..."
ln -sf /dev/null "$WORK/.bash_history"

say "Starting a shell that only resizes its history (must stay quiet)..."
bash -c 'export HISTSIZE=10000; true' </dev/null >/dev/null 2>&1 || true

done_msg "T1562.003 x3 alerts"
