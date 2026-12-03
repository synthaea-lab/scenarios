#!/usr/bin/env bash
# Local data staging scenario (T1074.001): user files gathered into one hidden directory.
#
# Before exfiltrating, an intruder's collector reads documents from all over a home
# directory and copies them into one place under /tmp. The agent's STAGING-DIR rule
# (agent crates/rules/src/staging.rs) joins, per process, the reads of at least 100 distinct
# user files spread over 10 directories with the creation of at least 50 files in one
# staging directory (a subdirectory of a temp root, or a hidden one), inside 10 minutes.
#
# The documents are 120 throwaway files in 12 folders of a work directory under the home
# directory, written by this shell's builtins. One python3 process then copies each into
# one directory under /tmp, reading and creating in turn as a copy loop does.
#
# Safety: only the throwaway files are read, and both work directories are removed on exit.
#
# Exactly one alert: the rule alerts once per staging directory and window.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/staging-dir.sh
#   3) expected in terminal A:
#      T1074.001 - files staged in one directory

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_command python3

readonly FOLDERS=12
readonly FILES_PER_FOLDER=10

# The rule counts reads below a home directory only, so the documents live there.
make_workdir DOCUMENTS "$HOME" synthaea-scenario-documents-
for (( folder = 0; folder < FOLDERS; folder++ )); do
    mkdir "$DOCUMENTS/project$folder"
    for (( index = 0; index < FILES_PER_FOLDER; index++ )); do
        printf 'synthaea scenario document %d.%d\n' "$folder" "$index" \
            > "$DOCUMENTS/project$folder/report$index.txt"
    done
done

make_workdir STAGE /tmp synthaea-scenario-stage-

say "Copying $((FOLDERS * FILES_PER_FOLDER)) documents into $STAGE with one process (T1074.001)..."
python3 - "$DOCUMENTS" "$STAGE" <<'PY'
import pathlib
import sys

documents, stage = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
for source in sorted(documents.glob("*/*.txt")):
    target = stage / f"{source.parent.name}-{source.name}"
    target.write_bytes(source.read_bytes())
PY

done_msg "the T1074.001 alert"
