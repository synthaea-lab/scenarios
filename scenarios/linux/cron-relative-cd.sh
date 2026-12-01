#!/usr/bin/env bash
# Cron persistence scenario (T1053.003), a GAP: a file written under /etc/cron.d/ by a
# relative path, by a shell that leaves the directory right after.
#
# The open probe reports the path the caller wrote (`job`) with its directory fd. The agent
# makes it absolute from /proc/<pid>/cwd, read when it normalizes the event (agent#443). A
# shell that has changed directory by then gets the wrong directory: on Debian 12 the write
# under /etc/cron.d/ was recorded under the directory the shell went back to, and no
# T1053.003 was raised (2026-12-01). cron-bypass.sh step 5 is the same write by a shell that
# stays a moment, which is resolved.
#
# Safety: the file holds a single comment line, so it declares no job. It is named
# `*.marker`, which Debian's cron skips, and it is removed on exit.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: sudo ./scenarios/linux/cron-relative-cd.sh
#   3) expected in terminal A (once the gap is closed):
#      T1053.003 — pid=... comm=bash: write to a known persistence path (/etc/cron.d/):
#      /etc/cron.d/synthaea-scenario-<pid>-cd.marker

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_root "it writes under /etc/cron.d/"
[ -d /etc/cron.d ] || die_precondition "/etc/cron.d does not exist on this host"

NAME="synthaea-scenario-$$-cd.marker"
TARGET="/etc/cron.d/$NAME"
[ -e "$TARGET" ] && die_precondition "$TARGET already exists"

cleanup() { [ -e "$TARGET" ] && rm -f "$TARGET"; true; }
add_cleanup cleanup

MARKER="# synthaea scenario marker (harmless; written and removed by scenarios/linux/cron-relative-cd.sh)"

say "Writing $NAME by a relative path from /etc/cron.d, then leaving the directory..."
cd /etc/cron.d
printf '%s\n' "$MARKER" > "$NAME"
cd /
# The shell stays alive, in another directory, while the agent reads the event.
sleep 1

say "Removing it..."
rm -f "$TARGET"

done_msg "the T1053.003 alert"
