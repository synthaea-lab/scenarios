#!/usr/bin/env bash
# Process injection through ptrace (T1055.008, Ptrace System Calls).
#
# An injector reaches into a process it did not start: it attaches with PTRACE_ATTACH,
# writes into the target's memory with PTRACE_POKEDATA (or its registers with
# PTRACE_SETREGS) and detaches, leaving its code to run under the target's identity. A
# debugger that launches its own program (gdb's `run`, strace) never does that: its child
# asks to be traced with PTRACE_TRACEME, and strace only reads.
#
# This scenario starts a `sleep` it owns as the target, then a Python process (a sibling,
# not the target's parent) attaches to it, reads one word of a writable mapping with
# PTRACE_PEEKDATA, writes the same word back with PTRACE_POKEDATA, and detaches. The Linux
# sensor reports each ptrace(2) call (PtraceEvent) at syscall entry.
#
# Safety: the word written is the word read, so the target's memory is unchanged; the
# target is the scenario's own `sleep`, killed on exit. Root is needed because Yama
# (ptrace_scope 1, the Debian default) refuses an attach to a process that is not a
# descendant.
#
# Self-check: the target is still alive after the detach (a stopped or killed target
# would mean the scenario disturbed it).
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: sudo ./scenarios/ptrace-inject.sh
#   3) expected in terminal A:
#      T1055.008 -- pid=... comm=python3: wrote into the memory or registers of pid=<sleep>
#      after attaching to it (PTRACE_POKEDATA)

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_root "Yama refuses an attach to a non-descendant below root"
require_command python3

sleep 60 &
TARGET=$!
add_cleanup kill_process "$TARGET"
# Let the target exec sleep, so its writable mappings are sleep's, not bash's mid-fork.
sleep 0.5

say "Attaching to pid $TARGET, rewriting one word of its memory in place, detaching (T1055.008)..."
python3 - "$TARGET" <<'PY'
import ctypes
import os
import sys

PTRACE_PEEKDATA = 2
PTRACE_POKEDATA = 5
PTRACE_ATTACH = 16
PTRACE_DETACH = 17

libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.restype = ctypes.c_long
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
target = int(sys.argv[1])


def ptrace(request, addr=0, data=0):
    ctypes.set_errno(0)
    result = libc.ptrace(request, target, ctypes.c_void_p(addr), ctypes.c_void_p(data))
    error = ctypes.get_errno()
    if result == -1 and error != 0:
        sys.exit(f"ERROR: ptrace({request}) failed: {os.strerror(error)}")
    return result


def first_writable_address():
    with open(f"/proc/{target}/maps", encoding="ascii") as maps:
        for line in maps:
            span, perms = line.split()[:2]
            if perms.startswith("rw"):
                return int(span.split("-")[0], 16)
    sys.exit("ERROR: the target has no writable mapping")


ptrace(PTRACE_ATTACH)
os.waitpid(target, 0)
address = first_writable_address()
word = ptrace(PTRACE_PEEKDATA, address)
ptrace(PTRACE_POKEDATA, address, word & 0xFFFFFFFFFFFFFFFF)
ptrace(PTRACE_DETACH)
PY

if ! kill -0 "$TARGET" 2>/dev/null; then
    check_fail "the target pid $TARGET is gone after the detach"
    exit_with_checks ""
fi

done_msg "the T1055.008 alert"
