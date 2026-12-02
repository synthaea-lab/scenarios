#!/usr/bin/env bash
# Base64 command piped to a shell (T1059.004, T1027): `base64 -d | sh` in one command line.
#
# The oldest dropper shape: the command is carried encoded and decoded into a shell by one
# pipeline. The Sigma rule rules/sigma/linux/base64_pipe_shell.yml fires on a command line
# that holds `base64 -d | sh` (or `bash`, `--decode`, `-D`). It reads the whole command
# line of one exec, here that of `bash -c`.
#
# Safety: the encoded command only prints a line. `ZWNobyBzeW50aGFlYSBzY2VuYXJpbyBtYXJrZXIK`
# is `echo synthaea scenario marker`.
#
# encoded-stager.sh runs `base64 --decode FILE | sh`, where the file name sits between the
# two words, which this rule does not match; this scenario is the form it does.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/base64-pipe-shell.sh
#   3) expected in terminal A:
#      T1059.004/T1027 - Base64-encoded command piped to a shell

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_command bash
require_command base64
require_command sh

say "Running a bash -c one-liner that decodes base64 into sh (T1059.004, T1027)..."
bash -c "echo ZWNobyBzeW50aGFlYSBzY2VuYXJpbyBtYXJrZXIK | base64 -d | sh"

done_msg "the base64 pipe to shell alert"
