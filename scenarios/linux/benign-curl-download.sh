#!/usr/bin/env bash
# Benign HTTPS download (no technique; the no-false-kills corpus, roadmap.md Sec 2).
#
# Fetching a file over HTTPS is the download half of almost every piece of ordinary tooling --
# an installer pulling a tarball, a CI job fetching an artifact, a browser loading a page -- and
# it is a false-positive source: curl resolves a hostname, connects out to a remote address on
# :443 and writes the response to a new file on disk. Resolve, connect, write is also the first
# move of a dropper, so the EDR must not react to the fetch alone. This downloads one benign,
# static file (a Debian mirror's Release index, which the host already trusts) over HTTPS to a
# throwaway path, and removes it on exit. Nothing downloaded is executed. It must raise NOTHING.
#
# A benign scenario is the inverse of an attack scenario: its sidecar lists no expected
# detection, so every alert the agent raises is reported as a false-positive finding.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/benign-curl-download.sh
#   3) expected in terminal A: no alert.

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

# A static, benign file served over HTTPS from the Debian CDN that a Debian host's apt already
# fetches. The download is the point; the body is never run.
URL=https://deb.debian.org/debian/dists/bookworm/Release

# One throwaway directory under the user's home, removed on exit by make_workdir. A user's
# downloads land in their home, not in /tmp.
make_workdir WORK "$HOME" synthaea-scenario-benign-curl-download-
OUTPUT="$WORK/Release"

# curl is the common case; wget is the fallback. The catalog `needs` column (curl/wget) skips
# the scenario when neither is installed; this picks whichever is present.
download() {
    if command -v curl >/dev/null 2>&1; then
        curl --silent --show-error --fail --location --max-time 30 --output "$OUTPUT" "$URL"
    elif command -v wget >/dev/null 2>&1; then
        wget --quiet --timeout=30 --output-document "$OUTPUT" "$URL"
    else
        die_precondition "neither curl nor wget is installed"
    fi
}

say "Downloading a benign file over HTTPS to a throwaway path..."
# A failed download (no network, mirror down) is an unmet precondition, not a detection result.
if ! download; then
    die_precondition "could not download $URL (no network?)"
fi

# A truncated download would be an unmet precondition too: the scenario is the fetch of a real
# file, not a zero-byte placeholder.
[ -s "$OUTPUT" ] || die_precondition "downloaded file is empty"

done_msg "no alert (an ordinary HTTPS download of a static file)"
