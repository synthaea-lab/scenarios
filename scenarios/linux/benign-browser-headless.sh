#!/usr/bin/env bash
# Benign headless browser render (no technique; the no-false-kills corpus, roadmap.md Sec 2).
#
# A browser is the single largest benign false-positive surface on a desktop: one command
# fans out into a tree of processes (the browser spawns a zygote, which spawns GPU, utility
# and renderer children in their own sandboxes), each writing into a profile directory and
# opening many sockets. That multi-process, multi-connection burst is exactly what behavioural
# detection built for malware tends to misread. This runs a real browser headless against a
# LOCAL file:// page -- so the shape is faithful and the run is deterministic: no network but one DNS lookup --
# dumping the rendered DOM and discarding it. Everything lives under one throwaway profile
# directory in $HOME, removed on exit. It must raise NOTHING.
#
# A benign scenario is the inverse of an attack scenario: its sidecar lists no expected
# detection, so every alert the agent raises is reported as a false-positive finding.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/benign-browser-headless.sh
#   3) expected in terminal A: no alert.

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

# The binary is packaged under several names across distributions. The catalog `needs` column
# skips the scenario when none is installed; this picks the first that is present.
BROWSER=""
for candidate in chromium chromium-browser google-chrome google-chrome-stable; do
    if command -v "$candidate" >/dev/null 2>&1; then
        BROWSER=$candidate
        break
    fi
done
[ -n "$BROWSER" ] || die_precondition "no chromium/chrome binary found"

# One throwaway directory under the user's home, removed on exit by make_workdir. A browser's
# profile lives in the user's home, not in /tmp.
make_workdir WORK "$HOME" synthaea-scenario-benign-browser-headless-
PAGE="$WORK/page.html"
PROFILE="$WORK/profile"

# The image points at a name under `.invalid` (RFC 6761: it never resolves), so every run makes
# the browser resolve a name: a DNS datagram, the network leg the correlator's dropper-chain and
# staging rules need beside the browser's own /tmp scratch files. Without it only some runs
# resolved a name (4 of 15 on Rocky 9.7, 2026-12-04), so a regression in that gate showed up
# one run in four. Nothing leaves the host but that lookup; the fetch fails, the DOM is dumped.
cat > "$PAGE" <<'HTML'
<!doctype html>
<title>Synthaea benign browser scenario</title>
<h1 id="marker">synthaea benign render</h1>
<img src="http://synthaea-scenario.invalid/pixel.png" alt="">
HTML

say "Rendering a local page headless with $BROWSER..."
# --headless --dump-dom renders the page and prints the DOM. --user-data-dir keeps the whole
# profile inside the throwaway directory; --no-sandbox lets it run in the lab's minimal
# environment; and the networking flags keep background networking off, so the one lookup above is
# the only traffic and the run is deterministic.
DOM="$WORK/dom.html"
if ! "$BROWSER" \
        --headless \
        --dump-dom \
        --no-sandbox \
        --disable-gpu \
        --no-first-run \
        --no-default-browser-check \
        --disable-background-networking \
        --user-data-dir="$PROFILE" \
        "file://$PAGE" > "$DOM" 2>/dev/null; then
    die_precondition "$BROWSER could not render the page headless"
fi

# The render must have produced the page's own content, so this really exercised the browser
# rather than failing silently.
grep -q "synthaea benign render" "$DOM" \
    || die_precondition "the rendered DOM did not contain the page's content"

done_msg "no alert (an ordinary headless browser render of a local page)"
