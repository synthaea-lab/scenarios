#!/usr/bin/env bash
# Sudo Vim shell escape scenario (T1548.003): `sudo vim -c ':!/bin/sh ...'`.
#
# A user allowed to run Vim through sudo turns the editor into a root shell with an ex
# command. The Sigma rule rules/sigma/linux/sudo_vim_shell_escape.yml fires on the exec of
# sudo whose command line runs vim, vi or nvim with an ex command that starts a shell.
# gtfobins-shells already runs the same escape without sudo; here the sudo exec is the
# subject.
#
# Safety: Vim reads no startup file (-u NONE), writes no viminfo (-i NONE) and edits no
# file; the shell it starts runs `true` and exits. Under sudo the escape runs as root, but
# it does nothing.
#
# Four alerts: the sudo rule (T1548.003) once; the per-binary rule vim_shell_escape
# (T1059.004) once, on the Vim exec; and the generic rule lolbin_shell_breakout
# (T1059.004/T1548) twice, on the sudo exec and on the Vim exec. The last two are the
# GTFOBins alerts of gtfobins-shells.sh.
#
# Not covered here: an escape typed inside an interactive Vim (no command-line ex command),
# and the same escape through vi, nvim, view or rvim.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/sudo-vim-shell-escape.sh
#   3) expected in terminal A:
#      T1548.003 - Sudo launches Vim with an explicit shell escape
#      T1059.004 - Shell spawned from vim's command line
#      T1059.004/T1548 - GTFOBins - system binary used to spawn a shell (twice)

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_command sudo
require_command vim
sudo -n true 2>/dev/null || die_precondition "passwordless sudo"

say "Running Vim through sudo with a shell escape that runs true (T1548.003)..."
sudo vim -es -u NONE -i NONE -c ':!/bin/sh -c true' -c ':q!'

done_msg "the T1548.003 alert, with its T1059.004 and T1059.004/T1548 companions"
