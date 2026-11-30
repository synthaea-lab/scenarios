#!/usr/bin/env bash
# Reading a watched credential file through a procfs alias (defense evasion of the file
# sensor's path filter; validates synthaea-lab/agent#357).
#
# The Linux file sensor drops reads under /proc/ before they reach userspace, because procfs
# is otherwise a flood of pseudo-file reads. But /proc/self/root/<path> and
# /proc/self/cwd/<path> are not pseudo-files: the kernel resolves them straight to the real
# file (/proc/self/root/etc/shadow IS /etc/shadow). A read-intent open through such an alias
# is therefore dropped like any other /proc read, so no FileOpenEvent is emitted and the
# credential-read rule (T1003.008) never sees it.
#
# This scenario opens /proc/self/root/etc/shadow for reading and closes it. The same file
# read through its real path /etc/shadow raises T1003.008 (see proc-name-spoof.sh); the
# procfs alias is the only thing changed. It is bound to a sidecar that expects T1003.008, so
# it starts passing once the sensor resolves procfs aliases for read-intent opens; until then
# it is a recorded gap, run only by name (set=gap), not in the gated default set.
#
# Safety: no byte of /etc/shadow is read; the descriptor is opened and closed. Root is needed
# only because /etc/shadow is root-readable.
#
# Self-check: the alias opened (the evasion path actually ran); a failure to open aborts the
# scenario non-zero.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: sudo ./scenarios/procfs-alias-read.sh
#   3) expected in terminal A: no T1003.008 alert (the gap); the same read through the real
#      path /etc/shadow would raise one.

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_root "/etc/shadow is readable only by root"
require_command python3

WATCHED=/etc/shadow
ALIAS=/proc/self/root$WATCHED

say "Opening $ALIAS for reading (a procfs alias of $WATCHED), then closing it (agent#357)..."
python3 - "$ALIAS" <<'PY'
import sys

# Open the procfs alias for reading and close it at once: the kernel resolves it to the real
# credential file, but the open is a read under /proc/ and the sensor drops it. No content is
# read.
with open(sys.argv[1], "rb"):
    pass
PY

done_msg "no T1003.008 alert (the procfs-alias gap); the same read through $WATCHED raises one"
