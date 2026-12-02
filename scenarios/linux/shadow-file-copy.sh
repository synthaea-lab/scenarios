#!/usr/bin/env bash
# Shadow password database copy scenario (T1003.008): `cp` with /etc/shadow as its source.
#
# An intruder copies the password hash file to read it at leisure or to take it away. The
# Sigma rule rules/sigma/linux/shadow_file_copy.yml fires on the exec of cp whose command
# line names /etc/shadow (or /etc/gshadow) as an argument.
#
# Safety: cp runs with --attributes-only, which copies the mode, owner and times but no
# data. Nothing of the password database lands in the work directory of the scenario,
# which is removed at exit. cp still opens /etc/shadow, which only root can do, so the
# scenario needs root.
#
# Two alerts, both T1003.008: the Sigma rule, on the exec of cp, and the agent's own
# credential-read rule, on the open of /etc/shadow by a program outside the authentication
# stack.
#
# Not covered here: a copy of the file by another program (`dd`, `cat >`, `rsync`), a copy
# of /etc/gshadow, and a copy of a backup of the database (/etc/shadow-).
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: sudo ./scenarios/linux/shadow-file-copy.sh
#   3) expected in terminal A:
#      T1003.008 - Shadow password database copied with cp
#      T1003.008 - opened /etc/shadow for reading from outside the authentication stack

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_root "cp opens /etc/shadow, which only root can read"
require_command cp
[ -e /etc/shadow ] || die_precondition "/etc/shadow not found"

make_workdir WORK /tmp synthaea-scenario-shadow-

say "Copying the attributes of /etc/shadow, without its data, into $WORK (T1003.008)..."
cp --attributes-only /etc/shadow "$WORK/shadow.copy"

done_msg "two T1003.008 alerts"
