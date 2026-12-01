#!/usr/bin/env bash
# Process injection through /proc/<pid>/mem (T1055.009, Proc Memory).
#
# An injector opens another process's /proc/<pid>/mem for writing, seeks to an address of the
# target and writes its code there with an ordinary write(2): no PTRACE_POKEDATA, no
# process_vm_writev, and no ptrace attach or stop either. The kernel lets the write through
# even to a read-only text page, which is why tools that patch a running process (and modern
# gdb, for its breakpoints) use it. A process that writes only into its own memory does not
# go through another pid's mem file.
#
# This scenario starts a `sleep` it owns as the target, then a Python process (a sibling,
# not the target's parent) opens /proc/<sleep>/mem read-write, reads 8 bytes of the target's
# first writable mapping and writes the same 8 bytes back at the same offset. The Linux
# sensor reports the write-intent open of a /proc path (FileOpenEvent): its path filter drops
# only reads under /proc.
#
# Safety: the bytes written are the bytes read, so the target's memory is unchanged; the
# target is the scenario's own `sleep`, killed on exit. Root is needed because opening
# another process's mem file for writing takes the ptrace access check, and Yama
# (ptrace_scope 1, the Debian default) refuses it for a process that is not a descendant.
#
# Self-check: the write covered all 8 bytes, and the target is still alive afterwards.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: sudo ./scenarios/linux/proc-mem-inject.sh
#   3) expected in terminal A: one T1055.009 alert naming the python3 writer and
#      /proc/<sleep>/mem

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_root "Yama refuses a write open of a non-descendant's /proc/<pid>/mem below root"
require_command python3

sleep 60 &
TARGET=$!
add_cleanup kill_process "$TARGET"
# Let the target exec sleep, so its writable mappings are sleep's, not bash's mid-fork.
sleep 0.5

say "Rewriting 8 bytes of pid $TARGET's memory in place through /proc/$TARGET/mem (T1055.009)..."
python3 - "$TARGET" <<'PY'
import os
import sys

WORD = 8
target = int(sys.argv[1])


def first_writable_address():
    with open(f"/proc/{target}/maps", encoding="ascii") as maps:
        for line in maps:
            span, perms = line.split()[:2]
            if perms.startswith("rw"):
                return int(span.split("-")[0], 16)
    sys.exit("ERROR: the target has no writable mapping")


address = first_writable_address()
memory = os.open(f"/proc/{target}/mem", os.O_RDWR)
try:
    word = os.pread(memory, WORD, address)
    if len(word) != WORD:
        sys.exit(f"ERROR: read {len(word)} bytes, not {WORD}")
    written = os.pwrite(memory, word, address)
    if written != WORD:
        sys.exit(f"ERROR: wrote {written} bytes, not {WORD}")
finally:
    os.close(memory)
PY

if ! kill -0 "$TARGET" 2>/dev/null; then
    check_fail "the target pid $TARGET is gone after the write"
    exit_with_checks ""
fi

done_msg "the T1055.009 alert"
