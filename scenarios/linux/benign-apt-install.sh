#!/usr/bin/env bash
# Benign package install and removal (no technique; no-false-kills corpus, roadmap.md Sec 2).
#
# Installing a package is routine administration: apt-get runs dpkg, which unpacks files,
# runs maintainer scripts (shell, often chmod/ln/ldconfig) and places a new executable on the
# system; removal runs them in reverse. A root process tree that writes executables and runs
# freshly written shell scripts is a classic false-positive source for behavioural detection.
# This installs one tiny, harmless package (GNU `hello`), runs it once, then purges it, so the
# host is left exactly as it was. It must raise NOTHING.
#
# The package is installed only if it is absent, and purged only when this scenario installed
# it, so a host that already has it is never changed.
#
# A benign scenario is the inverse of an attack scenario: its sidecar lists no expected
# detection, so every alert the agent raises is reported as a false-positive finding.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: sudo ./scenarios/linux/benign-apt-install.sh
#   3) expected in terminal A: no alert.

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_root
require_command apt-get "the scenario installs and removes a package"
require_command dpkg "the scenario checks whether the package is already installed"

# GNU hello: a tiny package whose binary lands in /usr/bin (on root's PATH) and which prints a
# line and exits without a terminal, so running it is deterministic and headless.
PACKAGE=hello

if dpkg -s "$PACKAGE" >/dev/null 2>&1; then
    die_precondition "$PACKAGE is already installed; the scenario will not touch a package it did not install"
fi

export DEBIAN_FRONTEND=noninteractive

say "Refreshing indices and installing $PACKAGE..."
# A failed install (no mirror, package gone) is an unmet precondition, not a detection
# result. Best-effort purge first, so a half-finished install never leaks onto the host.
if ! apt-get update -qq || ! apt-get install -y -qq "$PACKAGE"; then
    apt-get purge -y -qq "$PACKAGE" >/dev/null 2>&1 || true
    die_precondition "could not install $PACKAGE from the configured mirrors"
fi

# Purge it again on exit, restoring the host. Registered only after a successful install, so
# it never removes a package this scenario did not add.
purge_package() {
    apt-get purge -y -qq "$PACKAGE" >/dev/null 2>&1 || true
}
add_cleanup purge_package

say "Running $PACKAGE once (an exec of a just-installed program)..."
"$PACKAGE" >/dev/null

done_msg "no alert (an ordinary package install, run and removal)"
