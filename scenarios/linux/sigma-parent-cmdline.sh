#!/usr/bin/env bash
# Parents told by their command line (Sigma ParentCommandLine): four rules.
#
# rules/sigma/linux holds one rule per behaviour below, each keyed on the parent's arguments
# because its image says nothing: whoami under a JVM whose command line says Tomcat (a web
# shell's first command), a shell under a Python whose command line says Celery, the
# `git -p help` pager escape, and whoami under the `bash -i` a reverse shell starts.
#
# Safety: every command is harmless. The Tomcat JVM and git are stand-ins, copies of /bin/dash
# named .../bin/java and git, in a work directory under $HOME (not /tmp, so susp_tmp_exec does
# not fire on them); each starts one child (whoami, or `sh -c "exit 0"`). python3 runs
# os.system('true'); bash -i reads `whoami` from its input, with HOME pointed at the work
# directory so the user's .bashrc adds no children. No root needed.
#
# Expected: see the sidecar.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/sigma-parent-cmdline.sh
#   3) expected in terminal A: the titles of the four rules

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

for tool in python3 bash whoami setsid; do
    require_command "$tool"
done
[ -x /bin/dash ] || die_precondition "/bin/dash not found"
[ -n "${HOME:-}" ] && [ -d "$HOME" ] || die_precondition "HOME is not a directory"

make_workdir WORK "$HOME" .synthaea-scenario-parentcmd-
# `; exit 0` keeps dash from replacing itself with its last command, so the child is a
# child of `java` or `git`, whose command line is what the rules read.
mkdir -p "$WORK/tomcat/bin"
cp /bin/dash "$WORK/tomcat/bin/java"
cp /bin/dash "$WORK/git"

run() {
    say "  $1"
    shift
    "$@" </dev/null >/dev/null 2>&1 || true
}

say "Running the four parent command lines..."
run "whoami under a Tomcat JVM (T1505.003)" \
    "$WORK/tomcat/bin/java" -c "whoami; exit 0" java -Dcatalina.base=/var/lib/tomcat9 tomcat
run "shell under a Celery worker (T1059.004)" \
    python3 -c "import os; os.system('true')" celery worker
run "git -p help pager escape (T1059)" \
    "$WORK/git" -c 'sh -c "exit 0" "bash 0<&1"; exit 0' git -p help
say "  whoami under bash -i (T1059.004)"
# Its own session, so no controlling terminal: an interactive bash that finds one takes it for
# job control, and in a background process group of that terminal it is stopped by SIGTTIN,
# script and all, where timeout cannot end it (the rig from a Windows host, debian12,
# 2026-12-04, twice in two runs). setsid execs bash in place, so whoami's parent is still
# `bash -i`.
echo whoami | HOME="$WORK" setsid -w bash -i >/dev/null 2>&1 || true

done_msg "one alert per rule, four rules (see sigma-parent-cmdline.yaml)"
