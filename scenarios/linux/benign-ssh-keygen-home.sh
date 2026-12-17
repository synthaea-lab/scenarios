#!/usr/bin/env bash
# Benign SSH key generation under ~/.ssh (no technique; no-false-kills corpus).
#
# An administrator or developer runs `ssh-keygen` and `ssh-keygen -lf` on a new key pair in
# ~/.ssh. Writing a private key and reading it back is the file-system shape of key theft
# (T1552.004) and of authorized_keys persistence (T1098.004), but the key is made by the user,
# for the user, and not copied anywhere. It must raise NOTHING.
#
# The key pair has a name no real key has (synthaea-scn-NNNNN) and is deleted on exit.
# ~/.ssh/authorized_keys and the existing keys are not touched.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/benign-ssh-keygen-home.sh
#   3) expected in terminal A: no alert.

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_command ssh-keygen "openssh-clients"

mkdir -p "$HOME/.ssh"
chmod 700 "$HOME/.ssh"
KEY="$HOME/.ssh/synthaea-scn-$RANDOM"
add_cleanup rm -f "$KEY" "$KEY.pub"

say "Generating $KEY (ed25519, no passphrase), then reading its fingerprint..."
ssh-keygen -q -t ed25519 -N '' -C 'synthaea-scenario' -f "$KEY"
ssh-keygen -l -f "$KEY.pub" >/dev/null
ssh-keygen -y -f "$KEY" >/dev/null
[ -s "$KEY" ] || { echo "FAIL: no private key written" >&2; exit 1; }

done_msg "no alert"
