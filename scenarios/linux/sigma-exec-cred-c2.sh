#!/usr/bin/env bash
# Execution, credential access and C2 command lines (rules#11 batch 3): sixteen Sigma rules.
#
# rules/sigma/linux holds one rule per behaviour below: Python one-liners (base64, pty,
# os.system), an encoded shebang, the download-to-/tmp one-liner, nohup from /tmp, a shell
# under java, a scanner under node, TruffleHog, a SUID or .htpasswd search, a shell history
# read, an exploit repository cloned, an SSM agent re-registered, GobRAT's discovery grep and
# the two Triple Cross loaders.
#
# Safety: the commands that are harmless run for real: python3 runs code that spawns at most
# `/bin/sh -c true`, curl targets a closed local port, git clones a local empty repository,
# find, cat and grep read files of the work directory. The others run as stand-ins: copies of
# /bin/true (or of /bin/dash, for the two parents that must start a child) named after each
# tool, in a work directory under $HOME so that susp_tmp_exec does not fire on every one of
# them. No root needed.
#
# Expected: see the sidecar.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/sigma-exec-cred-c2.sh
#   3) expected in terminal A: the titles of the sixteen rules

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

for tool in python3 curl git find cat grep nohup; do
    require_command "$tool"
done
[ -x /bin/true ] && [ -x /bin/dash ] || die_precondition "/bin/true or /bin/dash not found"
[ -n "${HOME:-}" ] && [ -d "$HOME" ] || die_precondition "HOME is not a directory"

make_workdir WORK "$HOME" .synthaea-scenario-execcred-
for tool in trufflehog amazon-ssm-agent sudo; do
    cp /bin/true "$WORK/$tool"
done
# The parents of the two lineage rules: a shell that starts the child named in its
# command. `; exit 0` keeps dash from replacing itself with its last command, so the child
# is a child of `java` or `node`.
cp /bin/dash "$WORK/java"
cp /bin/dash "$WORK/node"
: > "$WORK/.bash_history"
git init -q "$WORK/exploit-poc"

run() {
    say "  $1"
    shift
    "$@" </dev/null >/dev/null 2>&1 || true
}

say "Running the execution, credential access and C2 command lines..."
run "python base64 one-liner (T1059.006)" \
    python3 -c "import base64; base64.b64decode('dHJ1ZQ==').decode()"
run "python pty (T1059.006)" python3 -c "import pty; pty.spawn"
run "python os.system shell (T1059.006)" python3 -c "import os; os.system('/bin/sh -c true')"
run "encoded shebang (T1140)" /bin/echo IyEvYmluL3NoCnRydWUK
run "download to /tmp and run (T1105)" \
    sh -c "/usr/bin/curl -s --max-time 2 -o /tmp/synthaea-scenario-absent http://127.0.0.1:9/; exit 0"
run "nohup from /tmp (T1059.004)" nohup /bin/true /tmp/
run "shell under java (T1190)" "$WORK/java" -c "/bin/sh -c true; exit 0"
run "TruffleHog under node (T1552.001)" "$WORK/node" -c "$WORK/trufflehog --version; exit 0"
run "SUID / .htpasswd search (T1083)" find "$WORK" -name .htpasswd
run "shell history read (T1552.003)" cat "$WORK/.bash_history"
run "exploit repository cloned (T1588.005)" git clone -q "$WORK/exploit-poc" "$WORK/clone"
run "SSM agent re-registered (T1219)" \
    "$WORK/amazon-ssm-agent" -register -code synthaea -id synthaea -region none
run "GobRAT discovery grep (T1082)" grep -q apached "$WORK/.bash_history"
run "Triple Cross TC loader (T1014)" "$WORK/sudo" tc qdisc add dev enp0s3 clsact
run "Triple Cross execve hijack (T1014)" "$WORK/sudo" ./execve_hijack

done_msg "one alert per rule, sixteen rules (see sigma-exec-cred-c2.yaml)"
