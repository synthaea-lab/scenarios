#!/usr/bin/env bash
# Systemd timer scenario (T1053.006, Scheduled Task/Job: Systemd Timers): a job scheduled with
# `systemd-run --on-active`, and a timer installed from a unit file pair.
#
# The journal sensor reports the start of a unit that is new on the host (agent
# crates/sensors/linux/journal/src/persistence.rs), and check_systemd_service_persistence
# (crates/rules/src/stateless/persistence.rs) tags a `.timer` unit T1053.006; check_persistence_write
# tags a `.timer` file written in a systemd unit directory T1053.006 too. An intruder schedules a
# payload for later without cron: `systemd-run --on-active=` (or `--on-calendar=`) writes its
# transient timer under /run/systemd/transient/, where no write rule looks, and only the journal
# records it; a persistent timer is a `.timer` and a `.service` under /etc/systemd/system/.
#
# Safety: both timers fire one hour from now and run /bin/true; the scenario stops them before
# the script ends, removes the unit files and reloads systemd, so nothing they name ever runs.
#
# Five alerts: T1053.006 for the systemd-run command (rules' Sigma systemd_run_timer) and for the
# transient timer's start, T1053.006 for the `.timer` file, T1543.002 for the `.service` file it
# runs, T1053.006 for that timer's start.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: sudo ./scenarios/linux/systemd-timer.sh
#   3) expected in terminal A:
#      T1053.006 — unit=synthaea-scenario-<pid>-run.timer pid=1: systemd unit new on this host started
#      T1053.006 — ... write to a known persistence path (/etc/systemd/system/): ...-file.timer
#      T1543.002 — ... write to a known persistence path (/etc/systemd/system/): ...-file.service
#      T1053.006 — unit=synthaea-scenario-<pid>-file.timer pid=1: systemd unit new on this host started

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_root "it schedules system timers"
require_command systemctl "the scenario schedules systemd timers"
require_command systemd-run

RUN_UNIT="synthaea-scenario-$$-run"
FILE_UNIT="synthaea-scenario-$$-file"
UNIT_DIR=/etc/systemd/system
[ -d "$UNIT_DIR" ] || die_precondition "no $UNIT_DIR on this host"
for path in "$UNIT_DIR/$FILE_UNIT.timer" "$UNIT_DIR/$FILE_UNIT.service"; do
    [ -e "$path" ] && die_precondition "$path already exists"
done

cleanup() {
    systemctl stop "$RUN_UNIT.timer" "$FILE_UNIT.timer" >/dev/null 2>&1 || true
    local removed=0 path
    for path in "$UNIT_DIR/$FILE_UNIT.timer" "$UNIT_DIR/$FILE_UNIT.service"; do
        [ -e "$path" ] && rm -f "$path" && removed=1
    done
    [ "$removed" -eq 1 ] && systemctl daemon-reload
    true
}
add_cleanup cleanup

say "Scheduling /bin/true one hour from now with systemd-run (transient timer, T1053.006)..."
systemd-run --quiet --on-active=1h --unit="$RUN_UNIT" /bin/true
sleep 2
systemctl stop "$RUN_UNIT.timer"

say "Installing $FILE_UNIT.timer and its service under $UNIT_DIR (T1053.006, T1543.002)..."
printf '[Unit]\nDescription=synthaea scenario (removed by systemd-timer.sh)\n[Service]\nType=oneshot\nExecStart=/bin/true\n' \
    > "$UNIT_DIR/$FILE_UNIT.service"
printf '[Unit]\nDescription=synthaea scenario (removed by systemd-timer.sh)\n[Timer]\nOnActiveSec=1h\n' \
    > "$UNIT_DIR/$FILE_UNIT.timer"
systemctl daemon-reload
systemctl start "$FILE_UNIT.timer"
sleep 2

say "Stopping and removing both timers..."
cleanup

done_msg "four T1053.006 alerts and one T1543.002"
