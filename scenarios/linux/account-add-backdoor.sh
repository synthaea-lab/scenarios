#!/usr/bin/env bash
# A local account created and given administrator rights (T1136.001, T1098).
#
# After a root compromise an intruder adds an account of their own: a user that survives a
# reboot and a password change on the account they came in through, in the group that may
# use sudo (`wheel` on RHEL and Fedora, `sudo` on Debian and Ubuntu). `useradd` writes
# /etc/passwd, /etc/shadow and /etc/group; `usermod -aG` rewrites /etc/group.
#
# Safety: the account has a name no real one has (synthaea-scn-NNNNN), no home directory, a
# `nologin` shell and a locked password, so nothing can log in with it. It is deleted on exit
# (`userdel`), also when the script is interrupted.
#
# Expected: see the sidecar. The commands are real, so the agent sees the shadow-utils
# programs write the account files.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: sudo ./scenarios/linux/account-add-backdoor.sh
#   3) expected in terminal A: see the sidecar

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_root "it creates and deletes a local account"
require_command useradd
require_command usermod
require_command userdel

ADMIN_GROUP=wheel
getent group wheel >/dev/null || ADMIN_GROUP=sudo
getent group "$ADMIN_GROUP" >/dev/null || die_precondition "no wheel or sudo group on this host"

NAME="synthaea-scn-$RANDOM"
getent passwd "$NAME" >/dev/null && die_precondition "account $NAME already exists"

add_cleanup userdel "$NAME"

say "Creating the account $NAME and adding it to $ADMIN_GROUP (T1136.001, T1098)..."
useradd --no-create-home --shell /usr/sbin/nologin "$NAME"
usermod --lock "$NAME"
usermod --append --groups "$ADMIN_GROUP" "$NAME"
id "$NAME" | grep -q "$ADMIN_GROUP" || { echo "FAIL: $NAME is not in $ADMIN_GROUP" >&2; exit 1; }

done_msg "alerts for the new account and its admin group (see the sidecar)"
