#!/usr/bin/env bash
# RESPONSE validation scenario (issue #25): automated kill + quarantine.
#
# One process beacons quickly to a local listener while a payload carrying a YARA
# marker is written to disk. With response enabled the agent kills the beaconing
# process and quarantines the payload, and audits both; with response off it does
# neither and audits that it would have (observe-only).
#
# Why this shape, not beacon.sh's: the kill fires on the correlator's `BAYES`
# verdict (crates/correlator), which counts each piece of evidence once. A system
# binary that beacons does not reach it, and must not: that is how a busy service
# got killed before. What reaches it is what an implant looks like: a binary dropped
# in /tmp that connects within two seconds of starting and keeps reconnecting from
# one process. So the implant here is a copy of the shell placed in /tmp (measured
# through the real detection path in crates/pipeline/src/sink/tests.rs's
# `a_beacon_with_a_dropped_payload_...` tests, in-process; this script is the same
# stream on a real kernel).
#
# Setup:
#   1) install scenarios/response-marker.yar under <content-dir>/rules/yara/
#      (see that file), so the agent loads it at start
#   2) terminal A, ENFORCE:  sudo target/release/agent run --enable-kill --enable-quarantine
#      terminal A, OBSERVE:  sudo target/release/agent run
#   3) terminal B:           EXPECT=enforce ./scenarios/response.sh
#                            EXPECT=observe ./scenarios/response.sh
#
# Expected in alerts.ndjson (see response.yaml): BAYES, RESPONSE-KILL and
# RESPONSE-QUARANTINE. The message says which: "killed pid N ..." and
# "quarantined <path> ..." when enforcing, "... (observe-only)" when not.
# Afterwards the payload can be put back:
#   agent quarantine --alerts <alerts.ndjson> list | restore <sha256>
#
# This script checks its own side and exits non-zero if it is not what EXPECT says:
#   enforce: the beaconing process was SIGKILLed and the payload is gone
#   observe: the beaconing process ran to completion and the payload is untouched
# It does not read the agent's alert log; that is what the replay engine is for.

set -uo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_expect_mode

PORT="${PORT:-4444}"
CONNECTIONS="${CONNECTIONS:-30}"   # 30s of beaconing: enough for the verdict, far more than needed
# Fixed default path, on purpose: the quarantine alert names it and the restore
# instructions above put it back there. Override with PAYLOAD=.
PAYLOAD="${PAYLOAD:-/tmp/synthaea-response-payload.bin}"
MARKER="SYNTHAEA-RESPONSE-SCENARIO-MARKER"

require_command nc "the listener needs it"

add_cleanup rm -f "$PAYLOAD"
# shellcheck disable=SC2016  # $1... are the inner bash's positional parameters
start_loopback_listener '
  while true; do
    nc -l -p "$1" >/dev/null 2>&1 || nc -l "$1" >/dev/null 2>&1
  done
' "$PORT"
sleep 1

# The dropped payload: opened for writing, which is what queues a YARA scan.
printf 'dropped payload %s\n' "$MARKER" > "$PAYLOAD"
echo "payload written: $PAYLOAD"

# The implant's binary: a copy of the shell dropped in /tmp, as a downloaded payload is.
IMPLANT_BIN="/tmp/synthaea-implant-$$"
cp "$(command -v bash)" "$IMPLANT_BIN"
chmod 0700 "$IMPLANT_BIN"
add_cleanup rm -f "$IMPLANT_BIN"

# The implant: ONE process that connects, closes, sleeps 1s, repeats. A subshell or a
# fresh `nc` per connection would be a new pid each time, and a kill only ever lands on
# the pid of the event that crossed the threshold.
# shellcheck disable=SC2016  # $1 and $2 are the implant's own positional parameters
"$IMPLANT_BIN" -c '
  for _ in $(seq 1 "$1"); do
    { exec 3<>"/dev/tcp/127.0.0.1/$2"; } 2>/dev/null
    exec 3>&- 3<&-
    sleep 1
  done
' implant "$CONNECTIONS" "$PORT" &
IMPLANT_PID=$!
echo "implant pid $IMPLANT_PID beaconing to 127.0.0.1:$PORT (${CONNECTIONS} connections, 1s apart)"

wait "$IMPLANT_PID"
IMPLANT_RC=$?
sleep 3   # the YARA scan and the quarantine run off the event path

killed=no
[ "$IMPLANT_RC" -eq 137 ] && killed=yes        # 128 + SIGKILL
payload=present
[ -e "$PAYLOAD" ] || payload=gone

echo "implant exit status: $IMPLANT_RC (killed: $killed)"
echo "payload: $payload"

if [ "$EXPECT" = enforce ]; then
  [ "$killed" = yes ]      || check_fail "expected the implant to be SIGKILLed"
  [ "$payload" = gone ]    || check_fail "expected the payload to be quarantined"
else
  [ "$killed" = no ]       || check_fail "observe-only must not kill the implant"
  [ "$payload" = present ] || check_fail "observe-only must not move the payload"
fi
exit_with_checks "OK ($EXPECT): this script's side matches; check RESPONSE-KILL / RESPONSE-QUARANTINE in the agent's alerts.ndjson"
