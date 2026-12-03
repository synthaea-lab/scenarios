#!/usr/bin/env bash
# Service stop burst scenario (T1489): the services ransomware stops before encrypting.
#
# Before encrypting, ransomware stops the database, backup and mail services so their files
# are not held open. The agent's SERVICE-STOP-BURST rule (agent crates/rules/src/servicestop.rs)
# counts distinct services stopped from one lineage: five inside 60 s make a burst.
#
# Five `systemctl --user stop` commands run here, one per service, the way a ransomware
# script loops over its list. The units are names no package installs, in the user's own
# service manager: nothing that exists is stopped, and `--user` needs no privilege.
# systemctl's own result does not matter to the rule, which reads the command line.
#
# Safety: no unit by these names exists; a failed stop changes nothing.
#
# Exactly one alert: the rule alerts once per lineage and window.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/service-stop-burst.sh
#   3) expected in terminal A:
#      T1489 - lineage stopped 5 distinct services

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_command systemctl "systemd"

say "Stopping five services that do not exist, one after the other (T1489)..."
for service in synthaea-scenario-db synthaea-scenario-backup synthaea-scenario-mail \
    synthaea-scenario-web synthaea-scenario-queue; do
    systemctl --user stop "$service.service" >/dev/null 2>&1 || true
done

done_msg "the T1489 alert"
