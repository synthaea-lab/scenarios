#!/usr/bin/env bash
# Process injection through process_vm_writev(2) (T1055, Process Injection).
#
# An injector copies its code straight into another process's address space with
# process_vm_writev(2): one call, no PTRACE_ATTACH, no stop of the target, none of ptrace's
# word-at-a-time choreography. Paired with a hijacked thread or a rewritten return address,
# that is the write half of shellcode injection on Linux. Ordinary software has almost no use
# for it: the kernel applies the ptrace access check (Yama included), so only a debugger, a
# checkpointer or an MPI runtime sharing buffers between its own ranks ever calls it on
# another process.
#
# This scenario starts a `sleep` it owns as the target, then a Python process (a sibling,
# not the target's parent) reads 8 bytes of the target's first writable mapping with
# process_vm_readv(2) and writes the same 8 bytes back with process_vm_writev(2). The Linux
# sensor reports each call (ProcessVmReadEvent, ProcessVmWriteEvent) at syscall entry.
#
# Safety: the bytes written are the bytes read, so the target's memory is unchanged; the
# target is the scenario's own `sleep`, killed on exit. Root is needed because Yama
# (ptrace_scope 1, the Debian default) refuses the access to a process that is not a
# descendant.
#
# Self-check: the call wrote all 8 bytes, and the target is still alive afterwards.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: sudo ./scenarios/linux/process-vm-write-inject.sh
#   3) expected in terminal A:
#      T1055 -- pid=... comm=python3: process_vm_writev into the memory of pid=<sleep>,
#      1 region(s), the first 8 bytes

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_root "Yama refuses process_vm_writev into a non-descendant below root"
require_command python3

sleep 60 &
TARGET=$!
add_cleanup kill_process "$TARGET"
# Let the target exec sleep, so its writable mappings are sleep's, not bash's mid-fork.
sleep 0.5

say "Rewriting 8 bytes of pid $TARGET's memory in place with process_vm_writev (T1055)..."
python3 - "$TARGET" <<'PY'
import ctypes
import os
import sys

WORD = 8


class Iovec(ctypes.Structure):
    _fields_ = [("iov_base", ctypes.c_void_p), ("iov_len", ctypes.c_size_t)]


libc = ctypes.CDLL(None, use_errno=True)
for name in ("process_vm_readv", "process_vm_writev"):
    function = getattr(libc, name)
    function.restype = ctypes.c_ssize_t
    function.argtypes = [
        ctypes.c_int,
        ctypes.POINTER(Iovec),
        ctypes.c_ulong,
        ctypes.POINTER(Iovec),
        ctypes.c_ulong,
        ctypes.c_ulong,
    ]
target = int(sys.argv[1])


def first_writable_address():
    with open(f"/proc/{target}/maps", encoding="ascii") as maps:
        for line in maps:
            span, perms = line.split()[:2]
            if perms.startswith("rw"):
                return int(span.split("-")[0], 16)
    sys.exit("ERROR: the target has no writable mapping")


def transfer(function, buffer, address):
    local = Iovec(ctypes.cast(buffer, ctypes.c_void_p), WORD)
    remote = Iovec(address, WORD)
    moved = function(target, ctypes.byref(local), 1, ctypes.byref(remote), 1, 0)
    if moved == -1:
        sys.exit(f"ERROR: {function.__name__} failed: {os.strerror(ctypes.get_errno())}")
    if moved != WORD:
        sys.exit(f"ERROR: {function.__name__} moved {moved} bytes, not {WORD}")


address = first_writable_address()
buffer = ctypes.create_string_buffer(WORD)
transfer(libc.process_vm_readv, buffer, address)
transfer(libc.process_vm_writev, buffer, address)
PY

if ! kill -0 "$TARGET" 2>/dev/null; then
    check_fail "the target pid $TARGET is gone after the write"
    exit_with_checks ""
fi

done_msg "the T1055 alert"
