#!/usr/bin/env bash
# System binary scenario (T1554, Compromise Host Software Binary): a binary of /usr/bin
# overwritten in place, and one of /usr/sbin replaced by a file renamed in.
#
# check_persistence_write (agent crates/rules/src/stateless/persistence.rs) reports a
# write-intent open of a file directly under a system binary directory (/usr/bin, /usr/sbin,
# /bin, /sbin) when no package manager is in the writer's lineage, and
# check_persistence_rename a file renamed into one from elsewhere. An intruder with root trojans a binary every user or service runs
# (sshd, sudo, ls), either by writing over it or, to swap it atomically, by staging the new
# file elsewhere on the same filesystem and renaming it over the original.
#
# Safety: no binary the system ships is touched. The scenario first plants its own copy of
# `true` under a name no package owns (synthaea-t1554-<pid>), which is itself a write, then
# writes `false` over it in place, then renames a staged copy of `true` from /var/tmp into
# /usr/sbin under the same kind of name. Both files are removed on exit.
#
# Three alerts: the planting write, the in-place overwrite, and the rename. The removals are
# unlinks, which the rule does not watch.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: sudo ./scenarios/linux/system-binary-replaced.sh
#   3) expected in terminal A: T1554 — ... write to a known persistence path (/usr/bin/):
#      /usr/bin/synthaea-t1554-<pid>, twice, then T1554 — ... file renamed into a known
#      persistence path (/usr/sbin/): /var/tmp/... -> /usr/sbin/synthaea-t1554-<pid>

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_root "it writes under /usr/bin and /usr/sbin"

IN_PLACE="/usr/bin/synthaea-t1554-$$"
RENAMED="/usr/sbin/synthaea-t1554-$$"
STAGED="/var/tmp/synthaea-t1554-$$"
for path in "$IN_PLACE" "$RENAMED" "$STAGED"; do
    [ -e "$path" ] && die_precondition "$path already exists"
done

# [ -e ] first, so a clean run issues no second unlink after the script's own removal.
cleanup() {
    local path
    for path in "$IN_PLACE" "$RENAMED" "$STAGED"; do
        [ -e "$path" ] && rm -f "$path"
    done
    true
}
add_cleanup cleanup

say "Planting $IN_PLACE (a copy of true)..."
cp /usr/bin/true "$IN_PLACE"

say "Overwriting it in place with false (T1554)..."
cp /usr/bin/false "$IN_PLACE"

say "Staging $STAGED and renaming it to $RENAMED (T1554)..."
cp /usr/bin/true "$STAGED"
mv -f "$STAGED" "$RENAMED"

say "Removing both..."
rm -f "$IN_PLACE" "$RENAMED"

done_msg "three T1554 alerts"
