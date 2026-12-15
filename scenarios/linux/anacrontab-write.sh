#!/usr/bin/env bash
# anacron persistence scenario (T1053.003): a line appended to /etc/anacrontab, the table anacron
# runs as root (RHEL's cronie-anacron starts it from /etc/cron.hourly/0anacron, Debian's anacron
# package from /etc/cron.d/anacron and anacron.timer). No cron directory that cron-d-write and
# cron-bypass write to is touched: the agent had no /etc/anacrontab entry before agent 86d0fa4d
# (audit, 2026-12-15).
#
# Safety: the appended line is a comment, so it declares no job. The table is copied first and
# restored byte for byte, without `cp -p`: setting its times back is what T1070.006 reports.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: sudo ./scenarios/linux/anacrontab-write.sh
#   3) expected in terminal A: T1053.003 for the append and for the restore, see
#      anacrontab-write.yaml.

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_root "it appends to and restores /etc/anacrontab"
require_command anacron
[ -f /etc/anacrontab ] || die_precondition "/etc/anacrontab does not exist on this host"

MARKER="# synthaea scenario marker (harmless; written and removed by scenarios/linux/anacrontab-write.sh)"
BACKUP="$(mktemp /root/synthaea-scenario-anacrontab.XXXXXX)"
cp /etc/anacrontab "$BACKUP"

restore_anacrontab() {
    cmp -s "$BACKUP" /etc/anacrontab || cp "$BACKUP" /etc/anacrontab
    rm -f "$BACKUP"
}
add_cleanup restore_anacrontab

say "Appending a comment line to /etc/anacrontab, then restoring it..."
printf '%s\n' "$MARKER" >> /etc/anacrontab
cp "$BACKUP" /etc/anacrontab

done_msg "T1053.003 for the append and for the restore"
