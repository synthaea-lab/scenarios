#!/usr/bin/env bash
# Cron persistence scenario (T1053.003): a file written under /etc/cron.d/.
#
# check_persistence_write (agent crates/rules/src/stateless/persistence.rs) fires on a
# write-intent open whose path holds a known persistence location. persistence-write.sh and
# profile-d-write.sh cover the shell configuration files (T1546.004). This one covers the
# cron entry of that list: an intruder with root drops a file in /etc/cron.d/, and the cron
# daemon runs the jobs it declares.
#
# Safety: the file holds a single comment line, so it declares no job, whatever the cron
# daemon reads. It is named `*.marker`, which Debian's cron skips (a name with a dot), and it
# is removed on exit.
#
# Exactly one alert: the file is written by one redirection (one open). The removal is an
# unlink, which this rule does not watch.
#
# Not covered here: /etc/crontab, /etc/cron.daily/ and its siblings, a user crontab installed
# with `crontab`, a file renamed into /etc/cron.d/ and a relative write: cron-bypass.sh.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: sudo ./scenarios/cron-d-write.sh (writes under /etc/cron.d/)
#   3) expected in terminal A:
#      T1053.003 — pid=... comm=...: write to a known persistence path (/etc/cron.d/):
#      /etc/cron.d/synthaea-scenario-<pid>.marker

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_root "it writes under /etc/cron.d/"
[ -d /etc/cron.d ] || die_precondition "/etc/cron.d does not exist on this host"

TARGET="/etc/cron.d/synthaea-scenario-$$.marker"
[ -e "$TARGET" ] && die_precondition "$TARGET already exists"

# [ -e ] first, so a clean run issues no second unlink after the script's own removal.
cleanup() { [ -e "$TARGET" ] && rm -f "$TARGET"; true; }
add_cleanup cleanup

say "Writing $TARGET (cron persistence, T1053.003; one comment line, no job)..."
MARKER_TEXT="# synthaea scenario marker"
MARKER_TEXT+=" (harmless; written and removed by scenarios/cron-d-write.sh)"
printf '%s\n' "$MARKER_TEXT" > "$TARGET"

say "Removing it..."
rm -f "$TARGET"

done_msg "the T1053.003 alert"
