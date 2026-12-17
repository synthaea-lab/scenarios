#!/usr/bin/env bash
# Benign SELinux diagnostics (no technique; no-false-kills corpus).
#
# An administrator checks why a service is denied: `sestatus`, `getsebool`, `ls -Z`,
# `restorecon` on a file, `semanage fcontext -l`, and `ausearch -m avc` over the audit log.
# They read /sys/fs/selinux, the policy store and /var/log/audit/audit.log, which are also what
# a defense-evasion or credential-hunting rule watches (T1562.001, T1005). Read-only apart
# from `restorecon` on a file the scenario created. It must raise NOTHING.
#
# Needs root, as ausearch and semanage do. Skips where SELinux is absent (Debian, Ubuntu).
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: sudo ./scenarios/linux/benign-selinux-diagnostics.sh
#   3) expected in terminal A: no alert.

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_root "ausearch and semanage read the audit log and the policy store"
require_command sestatus "policycoreutils"
require_command getsebool "libselinux-utils"
require_command restorecon "policycoreutils"
require_command ausearch "audit"
require_command semanage "policycoreutils-python-utils"

[ "$(sestatus | sed -n 's/^SELinux status:[[:space:]]*//p')" = enabled ] \
    || die_precondition "SELinux is not enabled"

make_workdir WORK /var/tmp "synthaea-scenario-selinux-"

say "Reading the SELinux state, the booleans, the file contexts and the AVC log..."
sestatus >/dev/null
getsebool -a >/dev/null
echo data > "$WORK/file"
ls -Z "$WORK/file" >/dev/null
chcon -t tmp_t "$WORK/file"
restorecon -v "$WORK/file" >/dev/null
semanage fcontext -l >/dev/null
ausearch -m avc,user_avc -ts recent >/dev/null 2>&1 || true

done_msg "no alert"
