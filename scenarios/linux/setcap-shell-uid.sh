#!/usr/bin/env bash
# File capability scenario (T1548): `setcap cap_setuid+ep` on a program named like a shell.
#
# An intruder with root gives a shell or an interpreter the cap_setuid capability so that
# any user who runs it can become root later. The Sigma rule
# rules/sigma/linux/setcap_shell_uid.yml fires on the exec of setcap whose command line
# grants cap_setuid with the effective and permitted flags to a name such as bash, python3
# or perl.
#
# Safety: the program is a copy of /bin/true named `bash`, in a work directory of the
# scenario only, so the capability goes to a file that does nothing. It is never run, and
# the directory is removed at exit. No real shell or interpreter is touched.
#
# Exactly one alert: one exec of setcap. The cp that makes the copy names no capability.
#
# Not covered here: the other capabilities that give root (cap_dac_override, cap_sys_admin),
# a capability set with `setcap -f` or from a file, and the exec of a program that already
# holds the capability.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: sudo ./scenarios/linux/setcap-shell-uid.sh
#   3) expected in terminal A:
#      T1548 - Setcap grants UID capability to a shell or interpreter

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_root "setcap writes a file capability"
require_command cp
# setcap is installed in /usr/sbin, which an unprivileged PATH may not hold.
SETCAP=$(command -v setcap || echo /usr/sbin/setcap)
[ -x "$SETCAP" ] || die_precondition "setcap not found (libcap2-bin)"

make_workdir WORK /tmp synthaea-scenario-setcap-
cp /bin/true "$WORK/bash"

say "Granting cap_setuid to $WORK/bash, a copy of /bin/true (T1548)..."
"$SETCAP" cap_setuid+ep "$WORK/bash"

done_msg "the T1548 alert"
