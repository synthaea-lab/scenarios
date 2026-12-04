#!/usr/bin/env bash
# Space after filename scenario (T1036.006, Masquerading: Space after Filename): a program named
# like a document, with a trailing space, run.
#
# check_space_after_filename (agent crates/rules/src/stateless/defense_evasion.rs) reports an
# exec whose image file name ends in a whitespace character. `report.txt ` shows as a text file
# in a file manager or an `ls`, and a user double-clicks or runs it; the kernel runs whatever
# program it is.
#
# Safety: the program is a copy of /bin/true in a work directory under $HOME (not /tmp, so the
# temp-directory Sigma rules do not fire on it); it does nothing and is removed on exit. No root
# needed.
#
# Exactly one alert: one exec.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/space-after-filename.sh
#   3) expected in terminal A: T1036.006 — ... program whose file name ends in whitespace
#      (\u{20}): ".../report.txt "

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

[ -x /bin/true ] || die_precondition "/bin/true not found"
[ -n "${HOME:-}" ] && [ -d "$HOME" ] || die_precondition "HOME is not a directory"

make_workdir WORK "$HOME" .synthaea-scenario-space-
PROGRAM="$WORK/report.txt "
cp /bin/true "$PROGRAM"

say "Running \"$PROGRAM\" (T1036.006)..."
"$PROGRAM"

done_msg "the T1036.006 alert"
