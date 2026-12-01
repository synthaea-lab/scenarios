#!/usr/bin/env bash
# Timestomp of a unit file with touch (T1070.006).
#
# An intruder who plants or edits a systemd unit copies another file's timestamps onto it so
# it does not stand out by its date. The Sigma rule
# rules/sigma/linux/touch_timestomp_service.yml fires on the exec of touch with a timestamp
# flag and a command line ending in `.service`.
#
# Safety: both files are empty throwaway ones in a work directory of their own. Nothing is
# written where systemd reads units, and nothing is loaded.
#
# Two alerts, where the agent also sees the timestamp change itself: the Sigma rule on the
# command line, and the built-in T1070.006 rule on the file's new times, which needs `bpf` in
# the active LSM list. The two files are created by redirections, and one touch runs.
#
# Not covered here: the -t and -d flags, and timestamps set without touch
# (timestomp-linux.sh).
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/touch-timestomp-service.sh
#   3) expected in terminal A:
#      T1070.006 - Timestamps altered on a systemd service file with touch
#      T1070.006 - pid=... comm=touch: explicit timestamp change requested for .../*.service

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_command touch

make_workdir WORK /tmp synthaea-scenario-timestomp-
REFERENCE="$WORK/reference"
UNIT="$WORK/synthaea-scenario.service"
: > "$REFERENCE"
: > "$UNIT"

say "Copying the reference file's timestamps onto $UNIT (T1070.006)..."
touch -r "$REFERENCE" "$UNIT"

done_msg "two T1070.006 alerts: the command line, and the new file times"
