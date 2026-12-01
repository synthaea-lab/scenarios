#!/usr/bin/env bash
# Shell history deletion scenario (T1070.003): `rm` of a .bash_history file.
#
# An intruder removes the shell history to hide the commands they typed. The Sigma rule
# rules/sigma/linux/history_file_deleted.yml fires on the exec of rm, unlink or shred on a
# history file name.
#
# Safety: the file is a throwaway one holding one harmless line, in a work directory of its
# own. No user's history is touched.
#
# Exactly one alert: one exec of rm names the file. The cleanup removes the directory, and
# its command line names no history file.
#
# Not covered here: a history emptied or redirected without one of those programs
# (`> ~/.bash_history`, `history -c`, HISTFILE=/dev/null).
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/history-file-delete.sh
#   3) expected in terminal A:
#      T1070.003 - Shell history file deleted

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

make_workdir WORK /tmp synthaea-scenario-history-
HISTORY_COPY="$WORK/.bash_history"
echo "echo harmless synthaea scenario line" > "$HISTORY_COPY"

say "Removing the throwaway history file $HISTORY_COPY (T1070.003)..."
rm "$HISTORY_COPY"

done_msg "the T1070.003 alert"
