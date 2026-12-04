#!/usr/bin/env bash
# Browser cookie and saved-login theft scenario (T1539, T1555.003): a dropped binary reads a
# Firefox profile's cookies.sqlite and a Chrome profile's Login Data.
#
# An infostealer, run from where it was dropped, copies the browser's cookie store (live web
# sessions it can replay without a password) and its saved logins. The agent's CREDENTIAL-READ
# rule (agent crates/rules/src/credfiles.rs) alerts on a read of either below a Chromium-family
# or Firefox profile in a home directory by a binary outside the system directories; the
# browser reading its own store from /usr/lib or /opt stays quiet.
#
# The reader is a copy of cat in a work directory under /tmp, so its image is outside the
# system directories. Both stores are throwaway files holding no browser data, each in a
# throwaway profile directory of its own (a fresh mktemp name), so no real profile is read,
# changed or removed. A browser root (~/.mozilla/firefox, ~/.config/google-chrome) the
# scenario had to create is removed again if it is empty on exit.
#
# Safety: the throwaway profiles are removed on exit; the copied cat writes to /dev/null.
#
# One T1539 and one T1555.003 alert: one process reading two kinds of store. The reader runs
# from /tmp, as a dropped tool does, so the Sigma rule for an exec from a temporary directory
# (T1059/T1036) fires on it once too.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/browser-store-read.sh
#   3) expected in terminal A: T1539, T1555.003 and T1059/T1036 alerts

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

case "$HOME" in
    /root | /home/?*) ;;
    *) die_precondition "HOME=$HOME is not under /home or /root, where the rule looks" ;;
esac

# make_browser_root VAR DIR — ensure the browser root DIR exists, removing it on exit when the
# scenario created it and it is empty again, then put a throwaway profile directory below it in VAR.
make_browser_root() {
    local root=$2 missing=() dir
    dir=$root
    while [ ! -d "$dir" ]; do
        missing+=("$dir")
        dir=$(dirname "$dir")
    done
    if [ "${#missing[@]}" -gt 0 ]; then
        ( umask 077 && mkdir -p "$root" )
        add_cleanup remove_empty_dirs "${missing[@]}"
    fi
    make_workdir "$1" "$root" synthaea-scenario.
}

make_browser_root FIREFOX_PROFILE "$HOME/.mozilla/firefox"
make_browser_root CHROME_PROFILE "$HOME/.config/google-chrome"
COOKIES="$FIREFOX_PROFILE/cookies.sqlite"
LOGINS="$CHROME_PROFILE/Login Data"
printf 'synthaea scenario placeholder, not a cookie store\n' > "$COOKIES"
printf 'synthaea scenario placeholder, not a login store\n' > "$LOGINS"

make_workdir WORK /tmp synthaea-scenario-browser-read-
DROPPED_READER="$WORK/collector"
cp /bin/cat "$DROPPED_READER"

say "Reading a throwaway Firefox cookie store and Chrome login store with $DROPPED_READER (T1539, T1555.003)..."
"$DROPPED_READER" "$COOKIES" "$LOGINS" >/dev/null

done_msg "T1539, T1555.003 and T1059/T1036 alerts"
