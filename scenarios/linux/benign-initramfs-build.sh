#!/usr/bin/env bash
# Benign initramfs build (no technique; no-false-kills corpus, roadmap.md Sec 2).
#
# Debian rebuilds the initramfs after every kernel, udev or systemd upgrade (dpkg's
# update-initramfs trigger), and an administrator runs `update-initramfs -u` by hand. Either
# way mkinitramfs and its hooks copy every kernel module and helper into a staging directory
# with `cp -p`, one process per file, each one an explicit timestamp request: on Debian 12 an
# upgrade that rebuilt the initramfs raised T1070.006 more than 800 times (lab, 2026-12-03).
# It must raise NOTHING.
#
# Safety: the image is written to the scenario's own work directory (`mkinitramfs -o`), not
# to /boot, so the boot image is untouched; mkinitramfs removes its staging directory under
# /var/tmp itself, and the work directory is removed on exit.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: sudo ./scenarios/linux/benign-initramfs-build.sh
#   3) expected in terminal A: no alert.

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_root "mkinitramfs reads every kernel module"
require_command mkinitramfs "the scenario builds an initramfs (Debian's initramfs-tools)"

KERNEL="$(uname -r)"
[ -d "/lib/modules/$KERNEL" ] || die_precondition "no /lib/modules/$KERNEL on this host"

make_workdir WORK /tmp synthaea-scenario-initramfs-

say "Building an initramfs for $KERNEL into $WORK (not /boot)..."
mkinitramfs -o "$WORK/initrd.img" "$KERNEL" </dev/null >/dev/null 2>&1

[ -s "$WORK/initrd.img" ] || die_precondition "mkinitramfs wrote no image"
say "Built $(du -h "$WORK/initrd.img" | cut -f1) image."

done_msg "no alert"
