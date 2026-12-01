#!/usr/bin/env bash
# Benign package-metadata refresh (no technique; the no-false-kills corpus, roadmap.md Sec 2).
#
# `apt-get update` is the most ordinary administrative command on a Debian host: a timer
# (apt-daily.timer) runs it twice a day, and an operator runs it before every install. It
# forks apt/http helper processes that connect out to the configured mirrors and rewrite the
# package indices under /var/lib/apt/lists/. That shape -- a root process spawning children
# that beacon to the network and write files -- is exactly what a naive sensor might flag, so
# the EDR must treat it as the benign baseline it is. This exercises that activity with the
# agent observing; it must raise NOTHING.
#
# A benign scenario is the inverse of an attack scenario: its sidecar lists no expected
# detection, so every alert the agent raises is reported as a false-positive finding.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: sudo ./scenarios/linux/benign-apt-update.sh
#   3) expected in terminal A: no alert.

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_root
require_command apt-get "the scenario refreshes the package indices"

say "Refreshing the package indices (apt-get update)..."
# Quiet and non-interactive: this is the routine refresh apt-daily.timer runs, not a change
# to the host. It only rewrites apt's own cache under /var/lib/apt/lists/. A failure here
# means no mirror is reachable, which is an unmet precondition, not a detection result.
if ! apt-get update -qq; then
    die_precondition "apt-get update failed (no mirror reachable from this host)"
fi

done_msg "no alert (an ordinary package-metadata refresh)"
