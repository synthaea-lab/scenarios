#!/usr/bin/env bash
# Shell one-liner piped into a second shell (T1059.004).
#
# The staging shape of many droppers: `bash -c "<something> | sh"`, where the first command
# produces the script the second shell runs. The Sigma rule
# rules/sigma/linux/shell_pipe_to_shell.yml keys on a `-c` invocation whose command line
# pipes into sh or bash. No base64 here, unlike argv.sh and encoded-stager.sh.
#
# Safety: the text piped into the second shell only prints a line.
#
# Exactly one alert: one exec carries both the `-c` and the pipe. The second shell's own
# command line is `sh`.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/shell-pipe-to-shell.sh
#   3) expected in terminal A:
#      T1059.004 - Shell one-liner piped into a second shell

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_command bash
require_command sh

say "Running a bash -c one-liner piped into sh (T1059.004)..."
bash -c "echo 'echo synthaea scenario marker' | sh"

done_msg "the T1059.004 alert"
