#!/usr/bin/env bash
# SSH private key theft scenario (T1552.004): a dropped binary reads ~/.ssh/<key>.
#
# An intruder's tool, run from where it was dropped, opens the user's SSH private key to
# copy it away. The agent's CREDENTIAL-READ rule (agent crates/rules/src/credfiles.rs)
# alerts on a read of a private key under a home directory's .ssh by a binary outside the
# system directories; `ssh` and `ssh-add` reading their own key from /usr/bin stay quiet.
#
# The reader is a copy of cat in a work directory under /tmp, so its image is outside the
# system directories. The key is a throwaway file holding no key material, at a key name the
# rule knows and the user does not use: the scenario refuses to run when that file already
# exists, so no real key is ever read, moved or removed.
#
# Safety: the throwaway key is created with mode 600 and removed on exit; the copied cat
# writes its contents to /dev/null.
#
# One T1552.004 alert: one read by one process. Writing the throwaway key is a write-only
# open, which the rule does not count, and the removal is an unlink, not an open. The
# reader runs from /tmp, as a dropped tool does, so the Sigma rule for an exec from a
# temporary directory (T1059/T1036) fires on it once too.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/ssh-private-key-read.sh
#   3) expected in terminal A:
#      T1552.004 - private key opened for reading from a binary outside the system directories

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

# The rule reads keys at <home>/.ssh/<name> only, so the path is the stimulus.
# id_ecdsa_sk is a hardware-backed key type a lab user does not hold.
SSH_DIR="$HOME/.ssh"
THROWAWAY_KEY="$SSH_DIR/id_ecdsa_sk"

[ -e "$THROWAWAY_KEY" ] && die_precondition "$THROWAWAY_KEY exists; refusing to touch a real key"
case "$HOME" in
    /root | /home/?*) ;;
    *) die_precondition "HOME=$HOME is not under /home or /root, where the rule looks" ;;
esac

if [ ! -d "$SSH_DIR" ]; then
    mkdir -m 700 "$SSH_DIR"
    add_cleanup remove_empty_dirs "$SSH_DIR"
fi
add_cleanup rm -f "$THROWAWAY_KEY"
( umask 077 && printf 'synthaea scenario placeholder, not a key\n' > "$THROWAWAY_KEY" )

make_workdir WORK /tmp synthaea-scenario-keyread-
DROPPED_READER="$WORK/collector"
cp /bin/cat "$DROPPED_READER"

say "Reading the throwaway key $THROWAWAY_KEY with $DROPPED_READER (T1552.004)..."
"$DROPPED_READER" "$THROWAWAY_KEY" >/dev/null

done_msg "the T1552.004 alert"
