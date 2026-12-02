#!/usr/bin/env bash
# Benign package install and removal on an RPM system (no technique; no-false-kills corpus,
# roadmap.md Sec 2). The dnf counterpart of benign-apt-install.sh.
#
# Installing a package is routine administration: dnf runs rpm, which unpacks files, runs
# scriptlets (shell, often ldconfig or restorecon) and places a new executable on the system;
# removal runs them in reverse. A root process tree that writes executables and runs freshly
# written scripts is a classic false-positive source for behavioural detection. This installs one
# tiny, harmless package (`tree`, 55 KB, from BaseOS), runs it once, then removes it, so the host
# is left exactly as it was. It must raise NOTHING.
#
# The package is installed only if it is absent, and removed only when this scenario installed
# it, so a host that already has it is never changed.
#
# A benign scenario is the inverse of an attack scenario: its sidecar lists no expected
# detection, so every alert the agent raises is reported as a false-positive finding.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: sudo ./scenarios/linux/benign-dnf-install.sh
#   3) expected in terminal A: no alert.

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_root
require_command dnf "the scenario installs and removes a package"
require_command rpm "the scenario checks whether the package is already installed"

# `tree`: a tiny package whose binary lands in /usr/bin and which prints a directory listing and
# exits without a terminal, so running it is deterministic and headless.
PACKAGE=tree

if rpm -q "$PACKAGE" >/dev/null 2>&1; then
    die_precondition "$PACKAGE is already installed; the scenario will not touch a package it did not install"
fi

say "Installing $PACKAGE..."
# A failed install (no mirror, package gone) is an unmet precondition, not a detection result.
# Best-effort removal first, so a half-finished install never leaks onto the host.
if ! dnf -y -q install "$PACKAGE"; then
    dnf -y -q remove "$PACKAGE" >/dev/null 2>&1 || true
    die_precondition "could not install $PACKAGE from the configured repositories"
fi

# Remove it again on exit, restoring the host. Registered only after a successful install, so
# it never removes a package this scenario did not add.
remove_package() {
    dnf -y -q remove "$PACKAGE" >/dev/null 2>&1 || true
}
add_cleanup remove_package

say "Running $PACKAGE once (an exec of a just-installed program)..."
"$PACKAGE" -L 1 / >/dev/null

done_msg "no alert (an ordinary package install, run and removal)"
