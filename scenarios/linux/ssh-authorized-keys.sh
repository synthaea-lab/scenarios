#!/usr/bin/env bash
# SSH authorized_keys persistence scenario (T1098.004): a line appended to the
# user's ~/.ssh/authorized_keys.
#
# An intruder who adds a public key there keeps a way back in that needs no password
# and survives a password change. Writing your own file takes no privilege. This
# scenario does it from a script, with a redirection the process arguments never show,
# so a rule on the command line cannot see it: only the file open can.
#
# Safety: the appended line is a comment, which sshd ignores, so no key is added and
# nothing can log in with it. The file must already exist. Cleanup truncates it back
# to its former size, so the keys already in it are never rewritten.
#
# Expected: two alerts, one for the append and one for the truncation in cleanup,
# which is itself a write-intent open on the same path.
#
# Not covered here: a key file replaced by a rename, a write through a path relative
# to ~/.ssh, and the paths sshd_config can name besides ~/.ssh/authorized_keys.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/ssh-authorized-keys.sh
#   3) expected in terminal A:
#      T1098.004 on the path .../.ssh/authorized_keys

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_command truncate

TARGET="$HOME/.ssh/authorized_keys"
[ -f "$TARGET" ] || die_precondition "$TARGET does not exist for this user"
[ -w "$TARGET" ] || die_precondition "$TARGET is not writable by this user"

SIZE=$(stat -c %s "$TARGET")
add_cleanup truncate -s "$SIZE" "$TARGET"

MARKER_TEXT="# synthaea scenario marker"
MARKER_TEXT+=" (a comment, no key; added and removed by scenarios/ssh-authorized-keys.sh)"

say "Appending a comment line to $TARGET (SSH key persistence, T1098.004; no key added)..."
# The leading newline keeps the marker off the last key line if that line has none.
printf '\n%s\n' "$MARKER_TEXT" >> "$TARGET"

done_msg "two T1098.004 alerts: this append, and the truncation that removes it on exit"
