#!/usr/bin/env bash
# Credential scraping through /proc/<pid>/mem (T1003.007, Proc Filesystem).
#
# Tools such as mimipenguin find a process that holds a password in clear (a login daemon, a
# keyring, an FTP server), read its address map from /proc/<pid>/maps, then read its memory
# through /proc/<pid>/mem and search it for the secret. No ptrace call is made: an ordinary
# read-only open and pread(2) are enough, for root or under a permissive Yama setting.
#
# This scenario starts a `sleep` it owns as the victim, with a throwaway marker in its
# environment, so the marker sits on the victim's stack. A Python process (a sibling, not the
# victim's parent) opens /proc/<sleep>/mem read-only, reads the [stack] mapping and searches
# it for the marker, the way a scraper searches for a password pattern.
#
# Safety: nothing is written; the only secret is the throwaway marker; the victim is the
# scenario's own `sleep`, killed on exit. Root is needed because reading another process's
# mem file takes the ptrace access check, and Yama (ptrace_scope 1, the Debian default)
# refuses it for a process that is not a descendant.
#
# Self-check: the marker was found in the victim's memory.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: sudo ./scenarios/linux/proc-mem-read.sh
#   3) expected in terminal A: one T1003.007 alert naming the python3 reader and
#      /proc/<sleep>/mem

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_root "Yama refuses a read of a non-descendant's /proc/<pid>/mem below root"
require_command python3

readonly MARKER="synthaea-scenario-password-$RANDOM$RANDOM"

SYNTHAEA_SCENARIO_SECRET="$MARKER" sleep 60 &
VICTIM=$!
add_cleanup kill_process "$VICTIM"
# Let the victim exec sleep, so its stack is sleep's, not bash's mid-fork.
sleep 0.5

say "Searching pid $VICTIM's stack for a secret through /proc/$VICTIM/mem (T1003.007)..."
python3 - "$VICTIM" "$MARKER" <<'PY'
import os
import sys

victim, marker = int(sys.argv[1]), sys.argv[2].encode()


def stack_span():
    with open(f"/proc/{victim}/maps", encoding="ascii") as maps:
        for line in maps:
            if line.rstrip().endswith("[stack]"):
                start, end = line.split()[0].split("-")
                return int(start, 16), int(end, 16)
    sys.exit("ERROR: the victim has no [stack] mapping")


start, end = stack_span()
memory = os.open(f"/proc/{victim}/mem", os.O_RDONLY)
try:
    stack = os.pread(memory, end - start, start)
finally:
    os.close(memory)
if marker not in stack:
    sys.exit("FAIL: the marker is not in the victim's stack")
PY

done_msg "the T1003.007 alert"
