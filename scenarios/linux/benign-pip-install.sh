#!/usr/bin/env bash
# Benign Python package install (no technique; the no-false-kills corpus, roadmap.md Sec 2).
#
# Installing a Python package into a virtual environment is among the most common things a
# developer's machine does, and it is a classic false-positive source: `python3 -m venv`
# copies an interpreter into a fresh tree under the user's home, then pip forks, connects out
# to the package index over HTTPS, downloads an archive and writes a new importable module
# into the environment. An interpreter spawning a network client that fetches code and drops
# it on disk is structurally what a staged download looks like, so the EDR must treat it as
# the ordinary developer activity it is. This creates a throwaway venv under $HOME, installs
# one tiny pure-Python wheel (`six`, which has no dependencies and no compiled extension),
# then uninstalls it, and removes the venv on exit. It must raise NOTHING.
#
# A benign scenario is the inverse of an attack scenario: its sidecar lists no expected
# detection, so every alert the agent raises is reported as a false-positive finding.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/benign-pip-install.sh
#   3) expected in terminal A: no alert.

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_command python3 "the scenario installs a package with pip"

# venv and its pip bootstrap are stdlib modules, not commands on PATH, so the catalog `needs`
# check cannot see them. A Debian host without the python3-venv package has the venv module but
# no ensurepip, so `python3 -m venv` cannot put pip in the environment; importing ensurepip is
# the precise probe for that. Missing tooling is an unmet precondition, not a detection result.
python3 -c "import ensurepip" >/dev/null 2>&1 \
    || die_precondition "python3 venv cannot bootstrap pip (no ensurepip; install python3-venv)"

# A tiny, pure-Python wheel with no dependencies and no compiled extension, so the install is a
# single download and a file write, deterministic and headless.
PACKAGE=six

# One throwaway directory under the user's home, removed on exit by make_workdir. A real
# developer's virtual environment lives in their home, not in /tmp.
make_workdir WORK "$HOME" synthaea-scenario-benign-pip-install-
VENV="$WORK/venv"

say "Creating a virtual environment under \$HOME..."
python3 -m venv "$VENV"

# The venv's own interpreter, so pip resolves to this environment without activating it.
PYTHON="$VENV/bin/python"

say "Installing $PACKAGE into the environment (pip fetches it over HTTPS)..."
# A failed install (no index reachable, package gone) is an unmet precondition, not a
# detection result.
if ! "$PYTHON" -m pip install --quiet --disable-pip-version-check "$PACKAGE"; then
    die_precondition "could not install $PACKAGE from the package index (no network?)"
fi

say "Uninstalling $PACKAGE again..."
"$PYTHON" -m pip uninstall --quiet --yes "$PACKAGE"

done_msg "no alert (an ordinary pip install and uninstall in a venv)"
