#!/usr/bin/env bash
# Systemd service persistence scenario (T1543.002): a unit installed now, and started.
#
# The journal sensor reports the start of a unit that is new on the host: one whose files
# changed within a day, or that no file defines (agent
# crates/sensors/linux/journal/src/persistence.rs), and check_systemd_service_persistence
# (crates/rules/src/stateless/persistence.rs) raises T1543.002 for it. An intruder who wants
# to survive a reboot writes a unit under /etc/systemd/system/ and starts it.
#
# Here the unit is a oneshot that runs /bin/true: it does nothing, is never enabled, and is
# removed on exit. The unit name is random, so two runs never share one.
#
# The scenario then starts a unit the distribution installed long ago
# (systemd-tmpfiles-clean.service, which a timer runs every day anyway). That start must raise
# nothing: until 2026-11-28 every unit alerted the first time the agent saw it start, and
# apt-daily.service, started by its timer, did in the lab. The sidecar's exact count is what
# checks it.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: sudo ./scenarios/systemd-unit-start.sh
#   3) expected in terminal A:
#      T1543.002 — pid=... comm=bash: write to a known persistence path (/etc/systemd/system/)
#      T1543.002 — unit=synthaea-demo-....service pid=1: systemd unit new on this host started
#      and nothing for systemd-tmpfiles-clean.service

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_root
require_command systemctl "the scenario installs and starts a systemd unit"

UNIT="synthaea-demo-$$-$RANDOM.service"
UNIT_FILE="/etc/systemd/system/$UNIT"

remove_unit() {
    systemctl stop "$UNIT" 2>/dev/null || true
    rm -f "$UNIT_FILE"
    systemctl daemon-reload
}
add_cleanup remove_unit

say "Installing $UNIT_FILE (a oneshot that runs /bin/true, never enabled)..."
cat > "$UNIT_FILE" <<UNIT_FILE_CONTENT
[Unit]
Description=Synthaea demo unit (benign, T1543.002 scenario)

[Service]
Type=oneshot
ExecStart=/bin/true
UNIT_FILE_CONTENT
systemctl daemon-reload

say "Starting $UNIT (T1543.002)..."
systemctl start "$UNIT"

OLD_UNIT="systemd-tmpfiles-clean.service"
if systemctl cat "$OLD_UNIT" > /dev/null 2>&1; then
    say "Starting $OLD_UNIT, installed with the distribution: no alert expected..."
    systemctl start "$OLD_UNIT"
else
    say "No $OLD_UNIT on this host: the no-alert half of the scenario is skipped."
fi

done_msg "two T1543.002 alerts for $UNIT (its file, then its start) and none for $OLD_UNIT"
