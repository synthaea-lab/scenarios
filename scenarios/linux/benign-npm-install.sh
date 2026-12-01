#!/usr/bin/env bash
# Benign npm package install (no technique; the no-false-kills corpus, roadmap.md Sec 2).
#
# Installing a Node.js dependency is ordinary developer activity and a notorious
# false-positive source: `npm install` forks a tree of short-lived processes, connects out to
# the registry over HTTPS, unpacks an archive and writes a new tree of JavaScript under
# node_modules/. That burst of child processes, network connections and file writes from a
# single command is the shape a naive sensor mistakes for a payload being staged. This creates
# a throwaway project under $HOME, installs one tiny dependency with no sub-dependencies
# (`isarray`), and removes the project and npm's cache on exit. It must raise NOTHING.
#
# A benign scenario is the inverse of an attack scenario: its sidecar lists no expected
# detection, so every alert the agent raises is reported as a false-positive finding.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/benign-npm-install.sh
#   3) expected in terminal A: no alert.

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_command npm "the scenario installs a dependency with npm"

# A tiny, dependency-free package, so the install is one download and one small tree write,
# deterministic and quick.
PACKAGE=isarray

# One throwaway directory under the user's home, removed on exit by make_workdir. A real
# developer's project tree lives in their home, not in /tmp.
make_workdir WORK "$HOME" synthaea-scenario-benign-npm-install-
PROJECT="$WORK/project"
mkdir -p "$PROJECT"
# Run npm from inside the throwaway project: `npm init` writes package.json to the current
# directory and ignores --prefix, so a --prefix alone would leak package.json into wherever the
# scenario was launched. With the cwd set, package.json and node_modules both land in PROJECT,
# under the work directory that is removed on exit.
cd "$PROJECT"

# Keep npm's cache inside the throwaway directory so the run touches nothing under the real
# ~/.npm and leaves nothing behind. Exported for the npm child processes.
export npm_config_cache="$WORK/npm-cache"

say "Creating an npm project under \$HOME..."
npm init --yes >/dev/null

say "Installing $PACKAGE (npm forks helpers and fetches it over HTTPS)..."
# A failed install (no registry reachable, package gone) is an unmet precondition, not a
# detection result.
if ! npm install --no-audit --no-fund --loglevel=error "$PACKAGE"; then
    die_precondition "could not install $PACKAGE from the registry (no network?)"
fi

done_msg "no alert (an ordinary npm install into a project)"
