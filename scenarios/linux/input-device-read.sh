#!/usr/bin/env bash
# Keylogging through the kernel's input devices (T1056.001).
#
# A Linux keylogger (logkeys, a few lines of Python with evdev) needs no X server: it opens
# the keyboard's evdev node, /dev/input/event<N>, and reads every key press of every session,
# console and SSH-forwarded X sessions alike. Only the input stack (the login manager that
# hands the node to a compositor, the X server, udev) opens those nodes in normal operation.
#
# This scenario opens the first event device whose name says keyboard, read-only, and
# closes it at once: the open is what a keylogger cannot avoid, and what the agent sees.
#
# Safety: nothing is read, so no key press is captured; the device is closed at once. Root
# is needed because the event nodes belong to root and the input group.
#
# Self-check: a keyboard event device was found and opened (none found is a precondition).
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: sudo ./scenarios/linux/input-device-read.sh
#   3) expected in terminal A: one T1056.001 alert naming /dev/input/event<N>

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_root "the input event nodes belong to root and the input group"
require_command python3

say "Opening the keyboard's input event device read-only (T1056.001)..."
python3 - <<'PY'
import os
import pathlib
import sys


def keyboard_event_node():
    for device in sorted(pathlib.Path("/sys/class/input").glob("event*")):
        name = (device / "device" / "name").read_text(errors="replace").lower()
        if "keyboard" in name:
            return f"/dev/input/{device.name}"
    return None


node = keyboard_event_node()
if node is None:
    print("ERROR: precondition not met: no keyboard input event device", file=sys.stderr)
    sys.exit(2)
os.close(os.open(node, os.O_RDONLY | os.O_NONBLOCK))
PY

done_msg "the T1056.001 alert"
