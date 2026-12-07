#!/usr/bin/env bash
# Container deployed with host access (T1610): an intruder holding the container runtime starts a
# container that is privileged, one that shares the host's PID namespace, and one that mounts the
# host's root filesystem, the three ways a container is made a foothold on its own host. The Sigma
# rule privileged_container_run of rules/sigma/linux fires on each command line. A fourth run
# mounts a host subdirectory only and must stay quiet.
#
# docker, podman and nerdctl are stand-ins: copies of /bin/true under those names in a hidden work
# directory under the home directory (not /tmp, whose exec rule would fire on each). The rule reads
# the image path and the command line only, so a stand-in is the stimulus the real runtime would be.
#
# Safety: /bin/true ignores its arguments, so no container is started and nothing is mounted; the
# work directory is removed on exit.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/privileged-container-run.sh
#   3) expected in terminal A: T1610 x3 alerts

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

[ -x /bin/true ] || die_precondition "/bin/true not found"
[ -n "${HOME:-}" ] && [ -d "$HOME" ] || die_precondition "HOME is not a directory"

make_workdir WORK "$HOME" .synthaea-scenario-container-run-
for tool in docker podman nerdctl; do
    cp /bin/true "$WORK/$tool"
done

say "Starting containers with host access through stand-ins (T1610)..."
"$WORK/docker" run --rm -d --privileged alpine sleep 600 </dev/null >/dev/null 2>&1 || true
"$WORK/podman" run --rm -d --pid=host alpine sleep 600 </dev/null >/dev/null 2>&1 || true
"$WORK/nerdctl" run --rm -d -v /:/host alpine chroot /host true </dev/null >/dev/null 2>&1 || true

say "Starting a container with a host subdirectory mounted (must stay quiet)..."
"$WORK/docker" run --rm -v /srv/app:/app -w /app node:20 npm test </dev/null >/dev/null 2>&1 || true

done_msg "T1610 x3 alerts"
