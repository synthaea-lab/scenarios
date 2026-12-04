#!/usr/bin/env bash
# Shell trap payload scenario (T1546.005, Event Triggered Execution: Trap): two shells planting a
# trap whose action starts a script with nohup, one fired on exit (signal 0, the POSIX spelling
# of EXIT), one on SIGTERM.
#
# The Sigma rule shell_trap_payload (rules repo, sigma/linux/shell_trap_payload.yml) reports a
# shell whose command line sets a trap that fetches, decodes or starts a program. The trap
# builtin runs its action later, when the shell exits or receives the signal, so the payload
# starts with no exec tied to the command that planted it.
#
# Safety: the payload is a two-line script in a work directory under $HOME (not /tmp, so the
# temp-directory Sigma rules do not fire on it); it only creates a marker file there, and the
# directory is removed on exit. The SIGTERM is sent by the shell to itself. No root needed.
#
# Exactly two alerts: one per shell.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/shell-trap-payload.sh
#   3) expected in terminal A: T1546.005 — Shell Trap That Launches a Payload, twice

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_command sh
require_command nohup
[ -n "${HOME:-}" ] && [ -d "$HOME" ] || die_precondition "HOME is not a directory"

make_workdir WORK "$HOME" .synthaea-scenario-trap-
PAYLOAD="$WORK/payload.sh"
# shellcheck disable=SC2016  # $0 and $1 are the payload script's own, expanded when it runs
printf '#!/bin/sh\n: > "$(dirname "$0")/fired-$1"\n' > "$PAYLOAD"

say "sh: trap on exit (signal 0) that starts the payload with nohup (T1546.005)..."
sh -c "trap 'nohup sh $PAYLOAD exit >/dev/null 2>&1' 0"

say "bash: trap on TERM that starts the payload with nohup, then a TERM to itself (T1546.005)..."
bash -c "trap 'nohup sh $PAYLOAD term >/dev/null 2>&1' TERM; kill -TERM \$\$"

[ -e "$WORK/fired-exit" ] || check_fail "the exit (signal 0) trap did not start the payload"
[ -e "$WORK/fired-term" ] || check_fail "the TERM trap did not start the payload"

done_msg "two T1546.005 alerts from the Sigma rule shell_trap_payload"
exit_with_checks "OK: both traps started the payload"
