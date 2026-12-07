#!/usr/bin/env bash
# Software packing (T1027.002): an intruder packs a payload with UPX so its bytes no longer match
# what scanners know, drops it and runs it. Here a copy of /bin/true is packed with upx in a work
# directory under the home directory and run once. The YARA rule upx_packed_elf of rules/yara
# fires on the packed file when it is written. A plain copy of the upx tool itself, an ELF carrying
# the UPX magic far inside its data, must stay quiet.
#
# The work directory is under the home directory, not /tmp, whose exec rule would fire on the run.
#
# Safety: the packed program is /bin/true; the work directory is removed on exit.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/upx-packed-exec.sh
#   3) expected in terminal A: the YARA alert (upx_packed_elf, T1027.002) and T1070.006 (upx
#      copies the source file's times onto the packed file)

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

UPX=$(command -v upx 2>/dev/null || true)
[ -n "$UPX" ] || die_precondition "upx not found (Debian: upx-ucl)"
[ -x /bin/true ] || die_precondition "/bin/true not found"
[ -n "${HOME:-}" ] && [ -d "$HOME" ] || die_precondition "HOME is not a directory"

make_workdir WORK "$HOME" .synthaea-scenario-upx-

say "Packing a copy of /bin/true with upx and running it (T1027.002)..."
cp /bin/true "$WORK/report"
"$UPX" -q -o "$WORK/report.packed" "$WORK/report" >/dev/null
"$WORK/report.packed"

say "Copying the upx tool itself (must stay quiet)..."
cp "$(readlink -f "$UPX")" "$WORK/upx-copy"

# The agent scans a written file 200 ms after its open: the work directory must outlive that, or
# the scan finds the file already removed and reports nothing.
sleep 2

done_msg "the YARA alert (upx_packed_elf) and T1070.006"
