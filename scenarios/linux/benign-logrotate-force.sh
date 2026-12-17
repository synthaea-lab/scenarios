#!/usr/bin/env bash
# Benign forced log rotation with logrotate (no technique; no-false-kills corpus).
#
# logrotate renames a log, creates a fresh empty one, and compresses the old copy: the same
# file-system shape as clearing a log (T1070.002) or ransomware renaming files. Every RHEL and
# Debian host runs it daily from a timer. The scenario does the same on a log of its own under
# $HOME, with its own state file, so no real log is touched. It must raise NOTHING.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/benign-logrotate-force.sh
#   3) expected in terminal A: no alert.

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_command logrotate "the logrotate package"
require_command gzip

make_workdir WORK "$HOME" "synthaea-scenario-logrotate-"

LOG="$WORK/app.log"
for i in $(seq 1 200); do printf '2026-12-17T10:00:%02d app[1]: request %d served\n' $((i % 60)) "$i"; done > "$LOG"

cat > "$WORK/logrotate.conf" <<CONF
$LOG {
    rotate 3
    compress
    missingok
    notifempty
    create 0644
}
CONF

say "Forcing a rotation of $LOG three times with logrotate -f (state kept in $WORK)..."
for _ in 1 2 3; do
    for i in $(seq 1 50); do printf 'more line %d\n' "$i"; done >> "$LOG"
    logrotate --force --state "$WORK/state" "$WORK/logrotate.conf"
done
[ -f "$LOG.1.gz" ] || { echo "FAIL: no rotated copy $LOG.1.gz" >&2; exit 1; }

done_msg "no alert"
