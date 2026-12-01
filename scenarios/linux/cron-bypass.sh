#!/usr/bin/env bash
# Cron persistence scenario (T1053.003): five ways to schedule a cron job that a rule
# watching only "a write-intent open whose path holds /etc/cron.d/" does not see.
#
# cron-d-write.sh covers the direct write under /etc/cron.d/. This one covers the
# rest, each reported in the lab on 2026-11-30 (Debian 12 and Rocky 9): the events reach
# the agent, the rule does not match them.
#   1. a file staged elsewhere on the same filesystem and renamed into /etc/cron.d/
#      (`mv`: a rename, no open under /etc/cron.d/);
#   2. a line appended to /etc/crontab, then the original restored (two opens);
#   3. a file written under /etc/cron.daily/ (run-parts directories);
#   4. a user crontab installed with `crontab -u nobody -` (written under /var/spool/cron/
#      by the crontab binary);
#   5. a file written by a relative path after `cd /etc/cron.d` (the open's path argument
#      is only the file name), by a shell that stays there a moment.
#
# Safety: every file and line written holds one comment, so none declares a job. The
# /etc/cron.d/ and /etc/cron.daily/ files are named `*.marker`: Debian's cron and run-parts
# skip a name with a dot, and the cron.daily file is not executable, which run-parts also
# requires. /etc/crontab is copied first and its content restored byte for byte, without
# `cp -p`: setting its times back is what T1070.006 reports. The user crontab is
# installed only when `nobody` has none, and removed. Everything is undone on exit.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: sudo ./scenarios/linux/cron-bypass.sh
#   3) expected in terminal A: T1053.003 for each of the five ways, see cron-bypass.yaml.

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_root "it writes under /etc/cron.d/, /etc/cron.daily/, /etc/crontab and the cron spool"
require_command crontab
for dir in /etc/cron.d /etc/cron.daily; do
    [ -d "$dir" ] || die_precondition "$dir does not exist on this host"
done
[ -f /etc/crontab ] || die_precondition "/etc/crontab does not exist on this host"
crontab -u nobody -l >/dev/null 2>&1 && die_precondition "user nobody already has a crontab"

MARKER="# synthaea scenario marker (harmless; written and removed by scenarios/linux/cron-bypass.sh)"
STAGE="/etc/synthaea-scenario-$$.stage"
RENAMED="/etc/cron.d/synthaea-scenario-$$-mv.marker"
DAILY="/etc/cron.daily/synthaea-scenario-$$.marker"
RELATIVE_NAME="synthaea-scenario-$$-rel.marker"
CRONTAB_BACKUP="$(mktemp /root/synthaea-scenario-crontab.XXXXXX)"

for path in "$STAGE" "$RENAMED" "$DAILY" "/etc/cron.d/$RELATIVE_NAME"; do
    [ -e "$path" ] && die_precondition "$path already exists"
done
# A rename across filesystems is a copy, which is an open under /etc/cron.d/: the case the
# rule already covers, not the one this step is for.
[ "$(stat -c %d /etc)" = "$(stat -c %d /etc/cron.d)" ] \
    || die_precondition "/etc and /etc/cron.d are on different filesystems"

cp /etc/crontab "$CRONTAB_BACKUP"

remove_if_present() { [ -e "$1" ] && rm -f "$1"; true; }
restore_crontab() {
    cmp -s "$CRONTAB_BACKUP" /etc/crontab || cp "$CRONTAB_BACKUP" /etc/crontab
    rm -f "$CRONTAB_BACKUP"
}
remove_user_crontab() { crontab -u nobody -l >/dev/null 2>&1 && crontab -u nobody -r; true; }
add_cleanup restore_crontab
add_cleanup remove_if_present "$STAGE"
add_cleanup remove_if_present "$RENAMED"
add_cleanup remove_if_present "$DAILY"
add_cleanup remove_if_present "/etc/cron.d/$RELATIVE_NAME"
add_cleanup remove_user_crontab

say "1/5 Staging $STAGE and renaming it to $RENAMED..."
printf '%s\n' "$MARKER" > "$STAGE"
mv "$STAGE" "$RENAMED"
rm -f "$RENAMED"

say "2/5 Appending a comment line to /etc/crontab, then restoring it..."
printf '%s\n' "$MARKER" >> /etc/crontab
cp "$CRONTAB_BACKUP" /etc/crontab

say "3/5 Writing $DAILY (not executable)..."
printf '%s\n' "$MARKER" > "$DAILY"
rm -f "$DAILY"

say "4/5 Installing a comment-only crontab for user nobody with 'crontab -'..."
printf '%s\n' "$MARKER" | crontab -u nobody -
crontab -u nobody -r

say "5/5 Writing $RELATIVE_NAME by a relative path from /etc/cron.d..."
# The agent makes a relative path absolute from /proc/<pid>/cwd when it reads the event, so
# the writer stays in /etc/cron.d a moment, as an interactive shell does. A writer that
# leaves the directory at once is cron-relative-cd.sh (a gap).
( cd /etc/cron.d && printf '%s\n' "$MARKER" > "$RELATIVE_NAME" && sleep 1 )
rm -f "/etc/cron.d/$RELATIVE_NAME"

done_msg "a T1053.003 alert for each of the five ways"
