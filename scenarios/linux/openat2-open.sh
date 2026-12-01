#!/usr/bin/env bash
# Opening a watched credential file through openat2(2) (defense evasion of a tracepoint-only
# file sensor; validates synthaea-lab/agent#349).
#
# The Linux file sensor attaches the syscalls:sys_enter_open and sys_enter_openat
# tracepoints, so it sees opens made through open(2) and openat(2). openat2(2) is a third,
# newer open syscall with the same effect; a process that opens a file through it reaches the
# same inode without passing either hooked tracepoint, so no FileOpenEvent is emitted and the
# credential-read rule (T1003.008) never sees the open. This is the "unhooked syscall"
# evasion.
#
# This scenario opens /etc/shadow for reading through openat2(2) and closes it at once. The
# very same open through openat(2) raises T1003.008 (see proc-name-spoof.sh, which reads the
# same file through openat and is detected); openat2 is the only thing changed. It is bound
# to a sidecar that expects T1003.008, so that when the sensor learns to dispatch openat2 the
# scenario starts passing; until then it is a recorded gap, run only by name (set=gap), not in
# the gated default set.
#
# Safety: no byte of /etc/shadow is read; the descriptor is opened and closed. Root is needed
# only because /etc/shadow is root-readable.
#
# Self-check: openat2(2) returned a descriptor (the evasion path actually ran). On a kernel
# without openat2 (before 5.6) the scenario reports an unmet precondition; the runner also
# skips it through the catalog's min_kernel.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: sudo ./scenarios/openat2-open.sh
#   3) expected in terminal A: no T1003.008 alert (the gap); the same read through openat(2)
#      would raise one.

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_root "/etc/shadow is readable only by root"
require_command python3

WATCHED=/etc/shadow

say "Opening $WATCHED for reading through openat2(2) instead of openat(2), then closing it (agent#349)..."
python3 - "$WATCHED" <<'PY'
import ctypes
import os
import struct
import sys

AT_FDCWD = -100
O_RDONLY = 0
ENOSYS = 38
# openat2(2) is a generic syscall; its number is 437 on every architecture that has it.
SYS_openat2 = 437

watched = sys.argv[1].encode()

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
libc.syscall.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ulong]

# struct open_how { __u64 flags; __u64 mode; __u64 resolve; }, all zero but the read flag.
how = struct.pack("QQQ", O_RDONLY, 0, 0)
ctypes.set_errno(0)
fd = libc.syscall(SYS_openat2, AT_FDCWD, watched, how, len(how))
if fd < 0:
    error = ctypes.get_errno()
    if error == ENOSYS:
        print("ERROR: precondition not met: openat2(2) not available on this kernel", file=sys.stderr)
        raise SystemExit(2)
    sys.exit(f"ERROR: openat2({sys.argv[1]}) failed: {os.strerror(error)}")
os.close(fd)
PY

done_msg "no T1003.008 alert (the openat2 gap); the same read through openat(2) raises one"
