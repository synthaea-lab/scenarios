#!/usr/bin/env bash
# Fileless execution through memfd_create (T1620, Reflective Code Loading).
#
# An attacker who never wants their payload on disk creates an anonymous file with
# memfd_create(2), writes the payload's bytes into it, and executes that descriptor: the
# code runs with no path a scanner or an allow-list can point at. The Linux sensor reports
# the memfd_create(2) (MemfdCreateEvent) and the exec (ExecEvent); the rule correlates an
# exec through /proc/self/fd/<n> (or /dev/fd/<n>) with a memfd the same process created
# moments earlier.
#
# This scenario creates one memfd, copies a benign on-disk binary (/bin/true) into it, and
# execs it from /proc/self/fd/<n> in the same process. The executed descriptor is the memfd
# the process just created, so the sensor's correlation fires; /bin/true then runs and exits
# 0. Nothing is written to disk and nothing is left behind.
#
# Safety: the payload is /bin/true, which does nothing and exits; the memfd is freed when the
# process exits. No privilege is needed.
#
# Self-check: the in-memory execution completed (/bin/true exited 0); a failure to create,
# write or exec the memfd aborts the scenario non-zero.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/memfd-exec.sh
#   3) expected in terminal A:
#      T1620 -- pid=... comm=...: executed from file descriptor <n> (/proc/self/fd/<n>), the
#      memfd this process created moments earlier

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_command python3

say "Creating an anonymous in-memory file, writing a benign ELF (/bin/true) into it, and executing it from its descriptor (T1620)..."
python3 - <<'PY'
import os

with open("/bin/true", "rb") as binary:
    image = binary.read()

# No close-on-exec, so /proc/self/fd/<fd> still resolves to the memfd after the exec.
fd = os.memfd_create("synthaea-memfd-exec", 0)
os.write(fd, image)
# Replace this process with the in-memory payload: the executed descriptor is the memfd
# this same pid created, which is what the sensor correlates. /bin/true then exits 0.
os.execv(f"/proc/self/fd/{fd}", ["synthaea-memfd-exec"])
PY

done_msg "the T1620 alert naming the execution from a file descriptor"
