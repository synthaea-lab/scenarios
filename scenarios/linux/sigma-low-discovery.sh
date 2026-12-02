#!/usr/bin/env bash
# The low-severity Sigma batch: twelve discovery, collection and access command lines.
#
# rules/sigma/linux holds one rule per behaviour below: a recursive capabilities search, the
# clipboard read with xclip, crontab -l, dd from /dev/zero, grep for an architecture name, the
# group database read, a ping to a private address, grep for a security agent's name, chown root
# with chmod u+s, the container checks through /proc and /.dockerenv, and a TeamViewer incoming
# session.
#
# Safety: everything runs for real except xclip and TeamViewer, which are stand-ins (copies of
# /bin/true, and of /bin/dash for the TeamViewer service that starts its desktop child), in a work
# directory under $HOME. getcap only lists the work directory, dd writes one block of zeros to a
# file of the work directory, ping targets 127.0.0.1, chown root fails without root so the setuid
# bit is set on nothing that changes owner, crontab -l and ls /.dockerenv only read. No root
# needed.
#
# Expected: see the sidecar.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/sigma-low-discovery.sh
#   3) expected in terminal A: the titles of the twelve rules

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

for tool in crontab dd grep getent ping cat ls; do
    require_command "$tool"
done
# getcap lives in /usr/sbin, outside an unprivileged user's PATH on Debian.
GETCAP=$(command -v getcap || true)
for candidate in /usr/sbin/getcap /sbin/getcap; do
    [ -n "$GETCAP" ] || { [ -x "$candidate" ] && GETCAP=$candidate; }
done
[ -n "$GETCAP" ] || die_precondition "getcap not found (libcap2-bin / libcap)"
[ -x /bin/true ] && [ -x /bin/dash ] || die_precondition "/bin/true or /bin/dash not found"
[ -n "${HOME:-}" ] && [ -d "$HOME" ] || die_precondition "HOME is not a directory"

make_workdir WORK "$HOME" .synthaea-scenario-lowdisc-
cp /bin/true "$WORK/xclip"
cp /bin/true "$WORK/TeamViewer_Desktop"
# `; exit 0` keeps dash from replacing itself with its last command, so the desktop process is
# a child of the service.
cp /bin/dash "$WORK/TeamViewer_Service"
: > "$WORK/target"

run() {
    say "  $1"
    shift
    "$@" </dev/null >/dev/null 2>&1 || true
}

say "Running the twelve low-severity command lines..."
run "recursive capabilities search (T1083)" "$GETCAP" -r "$WORK"
run "clipboard read with xclip (T1115)" "$WORK/xclip" -selection clipboard -o
run "crontab -l (T1007)" crontab -l
run "dd from /dev/zero (T1485)" dd if=/dev/zero of="$WORK/target" bs=512 count=1
run "grep for an architecture name (T1082)" grep x86_64
run "group database read (T1069.001)" getent group sudo
run "ping to a private address (T1018)" ping -c 1 -W 1 127.0.0.1
run "grep for a security agent (T1518.001)" grep falcond
run "chown root with chmod u+s (T1548.001)" \
    sh -c "chown root $WORK/target; chmod u+s $WORK/target; exit 0"
run "container check through /proc (T1082)" cat /proc/1/cgroup
run "container check through /.dockerenv (T1082)" ls -la /.dockerenv
run "TeamViewer incoming session (T1133)" \
    "$WORK/TeamViewer_Service" -c "$WORK/TeamViewer_Desktop --IPCport 5939 --Module 1; exit 0"

done_msg "one alert per rule, twelve rules (see sigma-low-discovery.yaml)"
