#!/usr/bin/env bash
# Log blinding and container pivot scenario: an intruder stops and masks the host's log
# collector so nothing reaches the local logs or the SIEM (T1562.006), then opens a shell inside
# a running container from the host (T1609). The Sigma rules of rules/sigma/linux
# (syslog_service_stopped, container_exec_shell) fire on these command lines.
#
# systemctl, kubectl and docker are stand-ins: copies of /bin/true under those names in a hidden
# work directory under the home directory (not /tmp, whose exec rule would fire on each). The
# rules read the image path and the command line only, so a stand-in is the stimulus the real
# program would be.
#
# Safety: /bin/true ignores its arguments, so no service is stopped and no container is touched;
# the work directory is removed on exit.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/sigma-log-stop-container-exec.sh
#   3) expected in terminal A: T1562.006 x2 and T1609 x2 alerts

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

[ -x /bin/true ] || die_precondition "/bin/true not found"
[ -n "${HOME:-}" ] && [ -d "$HOME" ] || die_precondition "HOME is not a directory"

make_workdir WORK "$HOME" .synthaea-scenario-logstop-
for tool in systemctl kubectl docker; do
    cp /bin/true "$WORK/$tool"
done

say "Stopping and masking the log collector through a stand-in (T1562.006)..."
"$WORK/systemctl" stop rsyslog.service </dev/null >/dev/null 2>&1 || true
"$WORK/systemctl" mask systemd-journald.service </dev/null >/dev/null 2>&1 || true

say "Opening shells inside containers through stand-ins (T1609)..."
"$WORK/kubectl" exec -it payments-7d9f -- /bin/sh </dev/null >/dev/null 2>&1 || true
"$WORK/docker" exec -it web bash </dev/null >/dev/null 2>&1 || true

done_msg "T1562.006 x2 and T1609 x2 alerts"
