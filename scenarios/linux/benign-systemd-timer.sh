#!/usr/bin/env bash
# Benign systemd service run (no technique; the no-false-kills corpus, roadmap.md Sec 2).
#
# Starting a service the distribution shipped is ordinary administration, and systemd itself
# does it on every timer tick. apt-daily.service -- run twice a day by apt-daily.timer -- is
# the exact unit that produced a false positive on an idle lab machine (roadmap.md Sec 1, the
# known idle-machine false positives): until 2026-11-28 the journal persistence sensor raised
# T1543.002 the first time the agent saw ANY unit start, apt-daily.service among them. This
# starts that same long-installed unit (falling back to systemd-tmpfiles-clean.service where
# apt-daily is absent) with the agent observing, to confirm the fix and keep the regression in
# the corpus. It must raise NOTHING.
#
# The unit is already installed and is only started, not created or enabled, so the host is
# left as it was.
#
# A benign scenario is the inverse of an attack scenario: its sidecar lists no expected
# detection, so every alert the agent raises is reported as a false-positive finding.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: sudo ./scenarios/linux/benign-systemd-timer.sh
#   3) expected in terminal A: no alert.

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_root
require_command systemctl "the scenario starts a systemd unit"

# A long-installed, benign oneshot the distribution ships. apt-daily.service is the unit that
# produced the known idle-machine false positive; systemd-tmpfiles-clean.service is the
# fallback on hosts without apt.
UNIT=""
for candidate in apt-daily.service systemd-tmpfiles-clean.service; do
    if systemctl cat "$candidate" >/dev/null 2>&1; then
        UNIT=$candidate
        break
    fi
done
[ -n "$UNIT" ] || die_precondition "no long-installed oneshot (apt-daily/systemd-tmpfiles-clean) on this host"

say "Starting $UNIT, a long-installed distribution unit (no alert expected)..."
systemctl start "$UNIT"

done_msg "no alert (an ordinary distribution service run) for $UNIT"
