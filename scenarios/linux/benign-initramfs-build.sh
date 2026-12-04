#!/usr/bin/env bash
# Benign initramfs build (no technique; no-false-kills corpus, roadmap.md Sec 2).
#
# Debian rebuilds the initramfs after every kernel, udev or systemd upgrade (dpkg's
# update-initramfs trigger), and an administrator runs `update-initramfs -u` by hand. Either
# way mkinitramfs and its hooks copy every kernel module and helper into a staging directory
# with `cp -p`, one process per file, each one an explicit timestamp request: on Debian 12 an
# upgrade that rebuilt the initramfs raised T1070.006 more than 800 times (lab, 2026-12-03).
# RHEL and Fedora do the same with dracut (kernel-install after a kernel or udev upgrade, or
# `dracut --force` by hand): `dracut-install` copies the units and udev rules of the system into
# /var/tmp/dracut.<id>/initramfs/, which raised 345 alerts on Rocky 9.7 (lab, 2026-12-04).
# It must raise NOTHING.
#
# Safety: the image is written to the scenario's own work directory (`mkinitramfs -o`,
# `dracut --force <file>`), not to /boot, so the boot image is untouched; the builder removes
# its staging directory under /var/tmp itself, and the work directory is removed on exit.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: sudo ./scenarios/linux/benign-initramfs-build.sh
#   3) expected in terminal A: no alert.

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_root "mkinitramfs reads every kernel module"
if command -v mkinitramfs >/dev/null 2>&1; then
    BUILDER=mkinitramfs
elif command -v dracut >/dev/null 2>&1; then
    BUILDER=dracut
else
    die_precondition "neither mkinitramfs (Debian's initramfs-tools) nor dracut (RHEL, Fedora) found"
fi

KERNEL="$(uname -r)"
[ -d "/lib/modules/$KERNEL" ] || die_precondition "no /lib/modules/$KERNEL on this host"

make_workdir WORK /tmp synthaea-scenario-initramfs-

say "Building an initramfs for $KERNEL with $BUILDER into $WORK (not /boot)..."
if [ "$BUILDER" = mkinitramfs ]; then
    mkinitramfs -o "$WORK/initrd.img" "$KERNEL" </dev/null >/dev/null 2>&1
else
    # --no-hostonly: the generic image, whatever the host's disks; dracut's own log is kept in
    # the work directory so a failed build is not a silent pass.
    dracut --force --no-hostonly "$WORK/initrd.img" "$KERNEL" </dev/null >"$WORK/dracut.log" 2>&1 \
        || die_precondition "dracut failed: $(tail -n 3 "$WORK/dracut.log")"
fi

[ -s "$WORK/initrd.img" ] || die_precondition "$BUILDER wrote no image"
say "Built $(du -h "$WORK/initrd.img" | cut -f1) image."

done_msg "no alert"
