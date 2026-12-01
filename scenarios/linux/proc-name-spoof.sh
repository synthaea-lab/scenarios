#!/usr/bin/env bash
# Masquerading a process name before a flagged action (T1036.004; also the positive control
# for the openat2 and procfs-alias credential-read gaps).
#
# A process can rename itself at runtime with prctl(PR_SET_NAME, ...), which changes the comm
# the kernel (and bpf_get_current_comm) reports for it. An attacker renames a tool to a benign
# system name — here "sshd", a member of the agent's authentication-stack allow-list — hoping
# a name-based rule will trust it. The credential-read rule does list the authentication stack
# as the only expected readers of the shadow files, so a reader that looks like "sshd" would be
# excluded by name.
#
# This scenario renames itself to "sshd" and then reads /etc/shadow through openat(2). It must
# still raise T1003.008: the rule excludes a shadow reader only when its exec-time image is a
# real authentication binary at a system path, not on the spoofable runtime comm, so the
# masquerade buys nothing (crates/rules/src/credfiles.rs, is_auth_stack). The alert names the
# spoofed comm ("sshd") yet fires, which is the point. Because the read goes through plain
# openat(2) of the real path, this scenario is also the positive control for openat2-open.sh
# and procfs-alias-read.sh: it proves the same read is detected when neither evasion is used.
#
# Safety: no byte of /etc/shadow is read; the descriptor is opened and closed. The rename
# affects only this process, which exits at once. Root is needed only because /etc/shadow is
# root-readable.
#
# Self-check: the rename and the open both succeeded; a failure aborts the scenario non-zero.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: sudo ./scenarios/proc-name-spoof.sh
#   3) expected in terminal A:
#      T1003.008 -- pid=... comm=sshd: opened /etc/shadow for reading from outside the
#      authentication stack

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_root "/etc/shadow is readable only by root"
require_command python3

WATCHED=/etc/shadow

say "Renaming this process to \"sshd\" with prctl(PR_SET_NAME), then reading $WATCHED through openat(2) (T1036.004)..."
python3 - "$WATCHED" <<'PY'
import ctypes
import sys

PR_SET_NAME = 15
# An authentication-stack comm the credential-read rule trusts by name (crates/rules, AUTH_STACK).
MASK_NAME = b"sshd"

watched = sys.argv[1]

libc = ctypes.CDLL(None, use_errno=True)
libc.prctl.restype = ctypes.c_int
libc.prctl.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
if libc.prctl(PR_SET_NAME, MASK_NAME, 0, 0, 0) != 0:
    sys.exit("ERROR: prctl(PR_SET_NAME) failed")

# A plain openat(2) read of the real path, under the spoofed name. No content is read.
with open(watched, "rb"):
    pass
PY

done_msg "the T1003.008 alert, naming comm=sshd yet firing (the masquerade does not evade it)"
