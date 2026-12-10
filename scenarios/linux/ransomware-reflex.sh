#!/usr/bin/env bash
# Ransomware reflex acceptance scenario (issue #82): a benign "encryptor" that reads the
# canaries and then renames its way through the directory must be killed before it has
# processed more than N files.
#
# The reflex (crates/rules/src/ransomware_join.rs) kills a process that raised the ransomware burst
# rule (T1486: RANSOMWARE_RENAME_THRESHOLD = 20 renames in 5 s) AND touched a planted canary
# within 60 s. So the earliest it can act is the 20th rename; N must be at least that plus
# the detection latency (sensor, ring buffer, drain, join). MAX_ENCRYPTED defaults to 60.
#
# This scenario creates and renames only its own throwaway files (doc_<n>.docx, 0 bytes) in
# the canary directory, and only reads the canaries; nothing is encrypted or deleted.
#
# Setup (Linux, root, eBPF):
#   1) pick a directory that is NOT under /tmp, /var/tmp or /dev/shm (the sensor drops
#      read-only opens there, so a read of a canary would never be seen) and that the agent
#      user can write, e.g. /srv/synthaea-lab-canaries; export CANARY_DIR to it
#   2) agent.toml:
#        [deception]
#        canary_dirs = ["/srv/synthaea-lab-canaries"]
#      (with the packaged unit add the directory to ReadWritePaths, docs/operations/deception.md)
#   3) terminal A, ENFORCE:  sudo target/release/agent run --enable-kill
#      terminal A, OBSERVE:  sudo target/release/agent run
#      Start it BEFORE this script and let it plant the canaries (it logs "canaries planted").
#   4) terminal B:           CANARY_DIR=... EXPECT=enforce ./scenarios/ransomware-reflex.sh
#                            CANARY_DIR=... EXPECT=observe ./scenarios/ransomware-reflex.sh
#
# Expected in alerts.ndjson (see ransomware-reflex.yaml): the canary detection (T1083,
# "canary file touched"), T1486, and RESPONSE-KILL: "killed pid N on a corroborated
# ransomware signal ..." when enforcing, "... would have been killed ... (observe-only)" when
# not. This script checks its own side and exits non-zero if it is not what EXPECT says:
#   enforce: the encryptor was SIGKILLed and at most MAX_ENCRYPTED files were renamed
#   observe: the encryptor ran to completion and every file was renamed
# It does not read the agent's alert log; that is what the replay engine is for.

set -uo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_expect_mode
CANARY_DIR="${CANARY_DIR:?set CANARY_DIR to the directory listed in [deception] canary_dirs}"
COUNT="${COUNT:-300}"                 # files the encryptor would process if nothing stopped it
MAX_ENCRYPTED="${MAX_ENCRYPTED:-60}"  # the acceptance bound N (see above)
PAUSE="${PAUSE:-0.04}"                # seconds between renames: a real encryptor does work per file

case "$CANARY_DIR" in
  /tmp | /var/tmp | /dev/shm | /tmp/* | /var/tmp/* | /dev/shm/*)
    die_precondition "CANARY_DIR must not be under /tmp, /var/tmp or /dev/shm: the sensor does not report reads there" ;;
esac
[ -d "$CANARY_DIR" ] || die_precondition "$CANARY_DIR is not a directory"
require_command python3

# The canaries are the files the agent planted: each starts with the decoy header. Stop at the
# first one: every open of a canary is a T1083 (one per file and per process), and the sidecar
# allows 3 (T1083 x1, +2). The agent plants four, so checking all of them here and reading all of
# them in the encryptor gave 8 (Rocky 9.7). The join needs only one touch within 60 s; the check
# and the encryptor open this one canary each: 2 alerts.
#
# The file must be one the agent has armed. A directory can hold decoy-headed files the agent no
# longer watches (left by an earlier seed or build): touching one raises no T1083 and the join
# never sees a canary, so there is no RESPONSE-KILL (Rocky 9.7, 2026-12-10: the first file by name
# was such a leftover, T1486 x3 and nothing else, 10 runs out of 10). The agent lists the ones it
# arms in <state_dir>/deception/inventory.json, readable by any user; read that first and fall
# back to the first decoy-headed file when it cannot be read.
live_canary() {
  local state inventory
  state=${SYNTHAEA_STATE_DIR:-$(sed -n 's/^state_dir[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' /etc/synthaea/agent.toml 2>/dev/null)}
  inventory="${state:-/var/lib/synthaea}/deception/inventory.json"
  [ -r "$inventory" ] || return 1
  python3 - "$inventory" "$CANARY_DIR" <<'PY'
import json, os, sys
inventory, canary_dir = sys.argv[1], os.path.normpath(sys.argv[2])
try:
    entries = json.load(open(inventory)).get("entries", [])
except (OSError, ValueError):
    sys.exit(1)
for entry in entries:
    path = entry.get("path", "")
    if os.path.normpath(os.path.dirname(path)) != canary_dir:
        continue
    try:
        with open(path, "rb") as f:
            if f.read(16).startswith(b"# SYNTHAEA DECOY"):
                print(path)
                sys.exit(0)
    except OSError:
        continue
sys.exit(1)
PY
}

CANARIES=()
if canary=$(live_canary); then
  CANARIES=("$canary")
else
  echo "no armed canary found in the agent's inventory: taking the first decoy-headed file"
  for candidate in "$CANARY_DIR"/*; do
    [ -f "$candidate" ] || continue
    if grep -q -m1 '^# SYNTHAEA DECOY' "$candidate" 2>/dev/null; then CANARIES=("$candidate"); break; fi
  done
fi
if [ "${#CANARIES[@]}" -eq 0 ]; then
  die_precondition "no canary in $CANARY_DIR: start the agent with [deception] canary_dirs first"
fi
echo "canary found: ${CANARIES[0]}"

# `find -delete`, not `rm -f doc_*`: the glob is 300 arguments, a command line of about 10 KB that
# the probe truncates, which the agent reports as T1027.010 (argv-padding.sh's technique).
cleanup() {
  find "$CANARY_DIR" -maxdepth 1 \( -name 'doc_*.docx' -o -name 'doc_*.docx.locked' \) -delete
  rm -f "${ENCRYPTOR_PY:-}"
}
add_cleanup cleanup
cleanup
create_throwaway_files "$CANARY_DIR" "$COUNT" 'doc_%d.docx'
echo "created $COUNT throwaway files in $CANARY_DIR"

# The encryptor: ONE process (the join is per pid), reads a canary by absolute path first
# (as one enumerating the directory does), then renames file after file.
ENCRYPTOR_PY="$(mktemp "${TMPDIR:-/tmp}/synthaea-reflex-encryptor-XXXXXX.py")"
cat > "$ENCRYPTOR_PY" <<'PY'
import os, sys, time
d, count, pause = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
for canary in sys.argv[4:]:
    with open(canary, "rb") as f:
        f.read(64)
for i in range(count):
    src = os.path.join(d, f"doc_{i}.docx")
    os.rename(src, src + ".locked")
    time.sleep(pause)
PY
python3 "$ENCRYPTOR_PY" "$CANARY_DIR" "$COUNT" "$PAUSE" "${CANARIES[@]}" &
ENCRYPTOR_PID=$!
echo "encryptor pid $ENCRYPTOR_PID"
wait "$ENCRYPTOR_PID"
RC=$?
sleep 2

renamed=$(find "$CANARY_DIR" -maxdepth 1 -name 'doc_*.docx.locked' | wc -l)
killed=no
[ "$RC" -eq 137 ] && killed=yes   # 128 + SIGKILL
echo "encryptor exit status: $RC (killed: $killed); files renamed: $renamed of $COUNT"

if [ "$EXPECT" = enforce ]; then
  [ "$killed" = yes ] || check_fail "expected the encryptor to be SIGKILLed"
  [ "$renamed" -le "$MAX_ENCRYPTED" ] \
    || check_fail "$renamed files renamed before the kill, more than N=$MAX_ENCRYPTED"
else
  [ "$killed" = no ] || check_fail "observe-only must not kill the encryptor"
  [ "$renamed" -eq "$COUNT" ] \
    || check_fail "observe-only must let the encryptor finish ($renamed of $COUNT)"
fi
exit_with_checks "OK ($EXPECT): this script's side matches; check the T1083 canary detection, T1486 and RESPONSE-KILL in the agent's alerts.ndjson"
