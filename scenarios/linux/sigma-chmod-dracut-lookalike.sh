#!/usr/bin/env bash
# chmod on a path shaped like dracut's staging tree, run by a script that is not dracut: the
# boundary of the chmod_sensitive_dirs filter for dracut (rules filter_main_dracut).
#
# The filter spares a chmod on /var/tmp/dracut.<id>/... only when dracut is the parent. An
# intruder who copies that path to hide a payload's chmod still gets the alert, because the
# parent here is this script. benign-initramfs-build is the other side: the real dracut build
# that must stay silent.
#
# Safety: the script creates a directory named /var/tmp/dracut.XXXXXX with an empty `initramfs`
# directory in it, changes that directory's mode, and removes everything on exit. No root needed.
#
# Expected: see the sidecar.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/sigma-chmod-dracut-lookalike.sh
#   3) expected in terminal A: the title of chmod_sensitive_dirs

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_command chmod

make_workdir WORK /var/tmp dracut.
mkdir "$WORK/initramfs"

say "Running chmod on a dracut-shaped staging path, parent is not dracut..."
say "  chmod 755 $WORK/initramfs (T1222.002)"
chmod 755 "$WORK/initramfs" </dev/null >/dev/null 2>&1 || true

done_msg "one chmod alert (see sigma-chmod-dracut-lookalike.yaml)"
