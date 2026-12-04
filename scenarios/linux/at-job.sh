#!/usr/bin/env bash
# at(1) job scenario (T1053.002, Scheduled Task/Job: At): a job queued with `at`, then removed.
#
# check_persistence_write (agent crates/rules/src/stateless/persistence.rs) reports a write to a
# job file of the at queue: /var/spool/cron/atjobs/ on Debian, /var/spool/at/ on RHEL and Fedora.
# `at` creates one file per job there (O_WRONLY|O_CREAT|O_EXCL), and atd runs it at its time: an
# intruder uses it to run a payload later, once, without touching cron.
#
# Safety: the job is a single `:` (a shell no-op) queued for one hour from now, and removed with
# `atrm` before the script ends, so atd never runs it. No root needed: any user `at` allows can
# queue a job.
#
# Exactly one alert: the job file. The queue's sequence counter (.SEQ), which `at` also rewrites,
# and the removal (an unlink) are not reported.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/at-job.sh
#   3) expected in terminal A: T1053.002 — ... write to a known persistence path
#      (/var/spool/cron/atjobs/ or /var/spool/at/): .../a...

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_command at "the scenario queues a job with at(1)"
require_command atq
require_command atrm
[ -d /var/spool/cron/atjobs ] || [ -d /var/spool/at ] \
    || die_precondition "no at queue (/var/spool/cron/atjobs on Debian, /var/spool/at on RHEL)"

say "Queuing a no-op job for one hour from now (T1053.002)..."
OUTPUT="$(printf ': synthaea scenario marker (removed by scenarios/linux/at-job.sh)\n' \
    | at now + 1 hour 2>&1)" || die_precondition "at refused the job: $OUTPUT"
JOB="$(printf '%s\n' "$OUTPUT" | sed -n 's/^job \([0-9]\+\) at .*/\1/p')"
[ -n "$JOB" ] || die_precondition "could not read the job number from: $OUTPUT"
add_cleanup atrm "$JOB"

say "Removing job $JOB..."
atrm "$JOB"

done_msg "the T1053.002 alert"
