#!/usr/bin/env bash
# Benign clock save by systemd-timesyncd (no technique; no-false-kills corpus, roadmap.md Sec 2).
#
# Once synchronized, systemd-timesyncd sets the mtime of /var/lib/systemd/timesync/clock to the
# current time every SaveIntervalSec (60 s by default), so that the next boot can advance a
# clock without an RTC to it (timesyncd.conf(5)). Each save is an explicit timestamp request,
# and on Debian 13 with network the default set raised T1070.006 from it in unrelated scenarios
# (lab, 2026-12-16). It must raise NOTHING.
#
# The scenario changes nothing: it waits for the next save of a timesyncd that is already
# running, which started before the agent like on any real host. It does not restart the
# service.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: sudo ./scenarios/linux/benign-timesyncd-clock.sh
#   3) expected in terminal A: no alert.

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_root "it reads the state of a system service"
require_command systemctl "it checks that systemd-timesyncd runs"
require_command timedatectl "it checks that systemd-timesyncd is synchronized"

CLOCK=/var/lib/systemd/timesync/clock
# SaveIntervalSec is 60 s by default; the margin covers a save that was just missed.
WAIT_SECONDS=75

systemctl is-active --quiet systemd-timesyncd \
    || die_precondition "systemd-timesyncd is not running (RHEL and Fedora use chronyd)"
[ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" = yes ] \
    || die_precondition "systemd-timesyncd is not synchronized (no NTP server reachable): it saves its clock only once synchronized"
[ -f "$CLOCK" ] || die_precondition "no $CLOCK yet"

before="$(stat -c %Y "$CLOCK")"
say "Waiting up to ${WAIT_SECONDS}s for systemd-timesyncd to save $CLOCK (mtime $before)..."
for _ in $(seq "$WAIT_SECONDS"); do
    [ "$(stat -c %Y "$CLOCK")" != "$before" ] && break
    sleep 1
done
after="$(stat -c %Y "$CLOCK")"
[ "$after" != "$before" ] \
    || die_precondition "systemd-timesyncd did not save $CLOCK within ${WAIT_SECONDS}s (SaveIntervalSec changed?)"
say "systemd-timesyncd saved its clock (mtime $after)."

done_msg "no alert"
