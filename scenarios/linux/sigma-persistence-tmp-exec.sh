#!/usr/bin/env bash
# The Sigma rules `persistence` and `susp_tmp_exec`: four persistence command lines, then a
# binary run from each of five temporary or user-writable directories.
#
# rules/sigma/linux/persistence.yml keys on the command line: `crontab -e`, an append to
# `~/.ssh/authorized_keys`, an append to `~/.bashrc`, `systemctl enable`. This scenario runs four of
# the six texts the rule lists (`>> /root/.ssh/authorized_keys` and `>> /etc/rc.local` are left
# out: they point at root's files).
# rules/sigma/linux/susp_tmp_exec.yml keys on the image path: /tmp/, /var/tmp/, /dev/shm/,
# /Downloads/ and /.cache/. One copy of /bin/true is run from each.
#
# Safety: nothing persists.
#   - `crontab -e` runs with an editor that changes nothing (`true`): no cron job is installed.
#   - The two appends write nothing (`:` is the no-op command) and run with HOME pointing at a
#     throwaway directory, so `~` is that directory and the real ~/.ssh and ~/.bashrc are not
#     touched.
#   - `systemctl enable` is a stand-in (a copy of /bin/true named systemctl): it enables nothing.
#   - The binaries run from the temporary directories are copies of /bin/true.
# Every directory the scenario creates is removed at exit. No root needed.
#
# Expected: see the sidecar.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/sigma-persistence-tmp-exec.sh
#   3) expected in terminal A: the persistence and temporary-directory alerts (see the sidecar)

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_command crontab
require_command bash
[ -x /bin/true ] || die_precondition "/bin/true not found"
if [ -z "${HOME:-}" ] || [ ! -d "$HOME" ]; then die_precondition "HOME is not a directory"; fi
for base in /tmp /var/tmp /dev/shm; do
    { [ -d "$base" ] && [ -w "$base" ]; } || die_precondition "$base is not a writable directory"
done

make_workdir WORK "$HOME" .synthaea-scenario-persist-
FAKE_HOME="$WORK/home"
mkdir -p "$FAKE_HOME/.ssh" "$FAKE_HOME/.cache" "$FAKE_HOME/Downloads"

say "Persistence command lines (nothing is installed)..."
# VISUAL wins over EDITOR in crontab(1), so both are set. `true` leaves the file as it was.
VISUAL=true EDITOR=true crontab -e >/dev/null 2>&1 || true
HOME="$FAKE_HOME" bash -c ': >> ~/.ssh/authorized_keys'
HOME="$FAKE_HOME" bash -c ': >> ~/.bashrc'
cp /bin/true "$WORK/systemctl"
"$WORK/systemctl" enable synthaea-scenario.service

# run_from DIR — copy /bin/true into DIR and run it there; a mount that forbids execution
# (noexec) would leave the rule nothing to see, so that fails loudly.
run_from() {
    cp /bin/true "$1/payload"
    "$1/payload" || {
        echo "FAIL: could not run $1/payload (a noexec mount?)" >&2
        exit 1
    }
    say "  ran a binary from $1"
}

say "Binaries run from temporary and user-writable directories..."
for base in /tmp /var/tmp /dev/shm; do
    make_workdir TMPEXEC "$base" synthaea-scenario-tmpexec-
    run_from "$TMPEXEC"
done
run_from "$FAKE_HOME/Downloads"
run_from "$FAKE_HOME/.cache"

done_msg "the persistence alerts and the temporary-directory execution alerts"
