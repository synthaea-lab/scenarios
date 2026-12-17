#!/usr/bin/env bash
# Benign sudo session (no technique; no-false-kills corpus).
#
# An administrator runs a few commands through sudo: `sudo -n true`, `sudo -n -l`, `sudo -n id`.
# Each sudo resolves the calling account and PAM opens a session. On a host with systemd-userdb
# (Fedora, RHEL 10) the name lookup can reach `systemd-userwork`, which reads /etc/shadow on
# behalf of the caller: the agent's credential-file rule (T1003.008) keeps that worker's reads
# on purpose, because it reads for any root client (agent docs/detection/rules.md). The ordinary
# sudo of every administrator is therefore the case to measure: it must raise NOTHING.
#
# Needs passwordless sudo, as the lab guests have. Skips otherwise.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/benign-sudo-command.sh
#   3) expected in terminal A: no alert.

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_command sudo
sudo -n true 2>/dev/null || die_precondition "sudo needs a password for this user"

say "Running three commands through sudo..."
sudo -n true
sudo -n -l >/dev/null
sudo -n id >/dev/null

done_msg "no alert"
