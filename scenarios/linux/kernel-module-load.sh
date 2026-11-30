#!/usr/bin/env bash
# Kernel module loaded from a staging directory (T1547.006, Kernel Modules and Extensions).
#
# A rootkit reaches ring 0 by loading its own module, and it does not install it under
# /lib/modules first: it drops the .ko in a writable directory and loads it from there.
# This scenario does the same with a module the distribution ships, `dummy` (a virtual
# network driver): it copies the distribution's file into a fresh directory under /tmp
# and loads that copy with insmod, which calls finit_module(2) on it. The Linux sensor
# reports the load as a KernelModuleEvent (LoadFd) whose path is the copy under /tmp.
#
# Safety: the module is the distribution's own, signed by it, unchanged. It is loaded with
# numdummies=0, so it creates no network interface, and removed with rmmod on exit. The
# scenario refuses to run when `dummy` is already loaded, so it never unloads a module the
# host was using.
#
# The /tmp path is the stimulus (a module loaded from outside the module tree), so the
# work directory is under /tmp on purpose.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: sudo ./scenarios/kernel-module-load.sh
#   3) expected in terminal A:
#      T1547.006 -- pid=... comm=insmod: kernel module loaded from outside the module tree:
#      /tmp/synthaea-scenario-kernel-module-load-XXXXXX/dummy.ko

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

MODULE=dummy

require_root "loading a kernel module needs CAP_SYS_MODULE"
require_command insmod "install kmod"
require_command rmmod "install kmod"
require_command modinfo "install kmod"
[ -d "/sys/module/$MODULE" ] && die_precondition "module $MODULE is already loaded; the scenario would unload it"
MODULE_FILE=$(modinfo -n "$MODULE" 2>/dev/null) || die_precondition "this kernel ships no $MODULE module"
[ -f "$MODULE_FILE" ] || die_precondition "this kernel ships no $MODULE module file (built in?)"

make_workdir WORKDIR /tmp "synthaea-scenario-kernel-module-load-"
STAGED="$WORKDIR/${MODULE_FILE##*/}"
cp "$MODULE_FILE" "$STAGED"

# [ -d ] first, so a run whose load failed issues no rmmod.
unload_module() { [ -d "/sys/module/$MODULE" ] && rmmod "$MODULE"; true; }
add_cleanup unload_module

say "Loading $STAGED (kernel module from a staging directory, T1547.006)..."
insmod "$STAGED" numdummies=0

say "Unloading it..."
rmmod "$MODULE"

done_msg "the T1547.006 alert"
