#!/usr/bin/env bash
# SELinux switched to permissive (T1562.001, Impair Defenses: Disable or Modify Tools).
#
# On a RHEL-family host SELinux is the mandatory access control that confines services
# (httpd, mysqld, sshd). An intruder with root runs `setenforce 0` first, so that the policy
# stops blocking what comes next. The change is one write to /sys/fs/selinux/enforce.
#
# Safety: the mode goes back to enforcing on exit (a registered cleanup), also when the script
# is interrupted. The scenario stops before changing anything unless SELinux is enforcing.
#
# Expected: a defense-evasion alert for the `setenforce 0` command line or the enforce write.
# The restore (`setenforce 1`) is the reverse change and must not be what the test relies on.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: sudo ./scenarios/linux/selinux-permissive.sh
#   3) expected in terminal A: T1562.001 for setenforce

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_root "it changes the SELinux mode"
require_command setenforce "policycoreutils"
require_command getenforce "libselinux-utils"

[ "$(getenforce)" = Enforcing ] || die_precondition "SELinux is not enforcing (getenforce: $(getenforce))"

add_cleanup setenforce 1

say "Setting SELinux to permissive with setenforce 0 (T1562.001); it is restored on exit..."
setenforce 0
[ "$(getenforce)" = Permissive ] || { echo "FAIL: SELinux is still $(getenforce) after setenforce 0" >&2; exit 1; }
sleep 1

done_msg "a T1562.001 alert for setenforce 0"
