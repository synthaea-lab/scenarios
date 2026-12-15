#!/usr/bin/env bash
# APT hook persistence scenario (T1546.016, and the T1053.003 a hook's write raises).
#
# APT runs the commands its configuration names (DPkg::Pre-Invoke, DPkg::Post-Invoke,
# APT::Update::Pre-Invoke, ...) as root, through `sh -c`, as children of apt-get, and
# apt-daily.timer runs apt unattended. Three steps:
#   1. a file written in /etc/apt/apt.conf.d/, where such a hook is declared (T1546.016);
#   2. an APT::Update::Pre-Invoke hook in a file APT_CONFIG names, so not on any command line,
#      that copies a file into /etc/cron.d/ (T1053.003);
#   3. the same hook given with `-o` on apt-get's command line (T1053.003, and the Sigma rule
#      apt_hook_shell, T1059.004, which reads that command line).
# The writes of steps 2 and 3 are descendants of a genuine apt-get. The agent's package-install
# exemption covered them before agent 86d0fa4d (audit, 2026-12-15): it now stops at an APT front
# end, so they must alert.
#
# Safety:
#  - the apt.conf.d file holds one comment and ends in `.disabled`, a suffix APT skips
#    (Dir::Ignore-Files-Silently): it declares nothing and is not even read;
#  - each hook copies a comment-only `*.marker` file (Debian's cron skips a name with a dot),
#    removed right after;
#  - apt-get update runs on an empty source list, with its lists, lock and partial directory in
#    a work directory and its binary caches off: no network, and the host's package indices
#    and caches are neither read nor rewritten. APT runs the Pre-Invoke hook before any fetch.
# Everything is removed on exit.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: sudo ./scenarios/linux/apt-hook-persistence.sh
#   3) expected in terminal A: see apt-hook-persistence.yaml.

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_root "it writes under /etc/apt/apt.conf.d/ and /etc/cron.d/"
require_command apt-get
for dir in /etc/apt/apt.conf.d /etc/cron.d; do
    [ -d "$dir" ] || die_precondition "$dir does not exist on this host"
done

MARKER="# synthaea scenario marker (harmless; written and removed by scenarios/linux/apt-hook-persistence.sh)"
CONF="/etc/apt/apt.conf.d/99synthaea-scenario-$$.disabled"
CRON_CONFIG="/etc/cron.d/synthaea-scenario-$$-aptconfig.marker"
CRON_OPTION="/etc/cron.d/synthaea-scenario-$$-aptoption.marker"
for path in "$CONF" "$CRON_CONFIG" "$CRON_OPTION"; do
    [ -e "$path" ] && die_precondition "$path already exists"
done

make_workdir WORK /root synthaea-scenario-apt-
mkdir -p "$WORK/lists/partial" "$WORK/sources.list.d"
printf '%s\n' "$MARKER" > "$WORK/job.marker"

remove_if_present() { [ -e "$1" ] && rm -f "$1"; true; }
add_cleanup remove_if_present "$CONF"
add_cleanup remove_if_present "$CRON_CONFIG"
add_cleanup remove_if_present "$CRON_OPTION"

APT_ISOLATED=(
    -qq
    -o "Dir::Etc::SourceList=/dev/null"
    -o "Dir::Etc::SourceParts=$WORK/sources.list.d"
    -o "Dir::State::Lists=$WORK/lists"
    -o "Dir::Cache::pkgcache="
    -o "Dir::Cache::srcpkgcache="
)

hook_wrote() {
    [ -f "$1" ] || { echo "ERROR: the APT hook did not write $1" >&2; exit 1; }
    rm -f "$1"
}

say "1/3 Writing a comment-only $CONF..."
printf '%s\n' "$MARKER" > "$CONF"
rm -f "$CONF"

say "2/3 apt-get update with a Pre-Invoke hook in an APT_CONFIG file..."
printf 'APT::Update::Pre-Invoke { "cp %s %s"; };\n' "$WORK/job.marker" "$CRON_CONFIG" \
    > "$WORK/apt.conf"
APT_CONFIG="$WORK/apt.conf" apt-get "${APT_ISOLATED[@]}" update \
    || say "apt-get update returned non-zero; the hook runs before any fetch"
hook_wrote "$CRON_CONFIG"

say "3/3 apt-get update with the same hook given with -o..."
apt-get "${APT_ISOLATED[@]}" -o "APT::Update::Pre-Invoke::=cp $WORK/job.marker $CRON_OPTION" update \
    || say "apt-get update returned non-zero; the hook runs before any fetch"
hook_wrote "$CRON_OPTION"

done_msg "T1546.016 once, T1053.003 twice (one per hook), T1059.004 once (Sigma, the -o hook)"
