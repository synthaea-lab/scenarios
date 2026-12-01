#!/usr/bin/env bash
# GTFOBins shell escapes scenario (T1059.004): eleven commands, twelve per-binary rules.
#
# A user allowed to run one ordinary program, often through sudo, turns it into a shell
# with an option of that program. rules/sigma/linux carries one rule per binary: apt, awk,
# capsh, env, find, flock, gcc, nice, rsync (two rules), ssh and vim. Each command below
# has the shape one of them keys on; rsync's single command raises both of its rules.
#
# Safety: nothing runs with more rights than the caller has, and every shell that starts
# does nothing: it runs `true`, or reads an empty standard input and exits. apt-get only
# prints its version, so the hook named on its command line is never run. rsync and ssh
# name a host that is never contacted: the command given as their transport replaces the
# connection and ends at once. Files are written in a work directory of the scenario only.
#
# rsync is given dash, not sh: `rsync -e /bin/sh` contains `nc -e /bin/sh`, which the
# reverse_shell rule also matches.
#
# Expected: twelve T1059.004 alerts, one per rule, and two more from the generic rule
# lolbin_shell_breakout (T1059.004/T1548), which also matches the find and vim commands.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/gtfobins-shells.sh
#   3) expected in terminal A: the titles of the twelve rules

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

for tool in apt-get awk env find flock gcc nice rsync ssh vim; do
    require_command "$tool"
done
# capsh is installed in /usr/sbin, which an unprivileged PATH may not hold.
CAPSH=$(command -v capsh || echo /usr/sbin/capsh)
[ -x "$CAPSH" ] || die_precondition "capsh not found (libcap2-bin)"
[ -x /bin/dash ] || die_precondition "/bin/dash not found (the shell rsync is given)"

make_workdir WORK /tmp synthaea-scenario-gtfobins-
cd "$WORK"

# Each escape runs with an empty input and its output dropped. Several exit non-zero by
# design (the shell given as a transport ends the connection): the exec is the behaviour.
escape() {
    say "  $1: $2"
    shift
    "$@" </dev/null >/dev/null 2>&1 || true
}

say "Running the shell escape of each binary (T1059.004)..."
escape apt-get apt-get -o APT::Update::Pre-Invoke::=true --version
escape awk awk 'BEGIN {system("/bin/sh -c true")}'
escape capsh "$CAPSH" --
escape env env /bin/sh -c true
escape find find . -maxdepth 0 -exec /bin/sh -c true \;
escape flock flock -u "$WORK/lock" /bin/sh -c true
escape gcc gcc -wrapper /bin/sh,-s -x c -c /dev/null -o "$WORK/empty.o"
escape nice nice /bin/sh
escape rsync rsync -e "/bin/dash -c true" synthaea-nohost:file "$WORK/copy"
escape ssh ssh -F /dev/null -o BatchMode=yes -o "ProxyCommand=;/bin/sh -c true" synthaea-nohost
escape vim vim -es -u NONE -i NONE -c ':!/bin/sh -c true' -c ':q!'

done_msg "twelve T1059.004 alerts and two T1059.004/T1548 alerts (find, vim)"
