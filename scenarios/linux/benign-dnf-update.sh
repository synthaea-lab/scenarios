#!/usr/bin/env bash
# Benign package-metadata refresh on an RPM system (no technique; no-false-kills corpus,
# roadmap.md Sec 2). The dnf counterpart of benign-apt-update.sh.
#
# Refreshing the repository metadata is routine: dnf-makecache.timer runs it on every RHEL-family
# host, and it is what `dnf update` does before anything else. It opens HTTPS connections to the
# mirrors from a freshly started process, which a behavioural rule can mistake for a downloader.
# This runs `dnf makecache --refresh`, which rewrites only dnf's own cache under /var/cache/dnf,
# and installs or removes nothing. It must raise NOTHING.
#
# A benign scenario is the inverse of an attack scenario: its sidecar lists no expected
# detection, so every alert the agent raises is reported as a false-positive finding.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: sudo ./scenarios/linux/benign-dnf-update.sh
#   3) expected in terminal A: no alert.

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_root
require_command dnf "the scenario refreshes the repository metadata"

say "Refreshing the repository metadata (dnf makecache --refresh)..."
# Quiet and non-interactive. A failure here means no mirror is reachable, which is an unmet
# precondition, not a detection result.
if ! dnf -q makecache --refresh; then
    die_precondition "dnf makecache failed (no mirror reachable from this host)"
fi

done_msg "no alert (an ordinary package-metadata refresh)"
