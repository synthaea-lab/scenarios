#!/usr/bin/env bash
# Persistence locations beyond the first list (T1574.006, T1556.003, T1543.002, T1546.004,
# T1546.017, T1547.013, T1037.004, T1037, T1548.003): one write-intent open in each.
#
# check_persistence_write (agent crates/rules/src/stateless/persistence.rs) fires on a
# write-intent open whose path holds a known persistence location. Its first list covered
# .bashrc/.zshrc, /etc/profile.d/, cron, /etc/systemd/system/ and authorized_keys
# (persistence-write.sh, profile-d-write.sh, cron-d-write.sh, cron-bypass.sh). This one
# writes in every other place a Linux intruder commonly uses to come back or to keep root:
#    1. /etc/ld.so.preload                       (T1574.006, preloaded into every process)
#    2. a file under /etc/ld.so.conf.d/          (T1574.006, the linker's search path)
#    3. a file under /etc/pam.d/                 (T1556.003, a PAM service configuration)
#    4. a pam_*.so in the PAM module directory   (T1556.003, a PAM module)
#    5. a file under /usr/lib/systemd/system/    (T1543.002, a vendor system unit)
#    6. a file under /etc/systemd/user/          (T1543.002, a user unit for every user)
#    7. a file under ~/.config/systemd/user/     (T1543.002, one user's unit)
#    8. a file under /etc/systemd/system-generators/ (T1543.002, run at every boot)
#    9. ~/.profile                               (T1546.004, a login shell's profile)
#   10. ~/.bash_profile                          (T1546.004)
#   11. ~/.bash_login                            (T1546.004)
#   12. ~/.bash_logout                           (T1546.004)
#   13. /etc/profile                             (T1546.004)
#   14. a file under /etc/udev/rules.d/          (T1546.017, a udev rule)
#   15. a file under ~/.config/autostart/        (T1547.013, an XDG autostart entry)
#   16. /etc/rc.local                            (T1037.004, an RC script)
#   17. a file under /etc/init.d/                (T1037, a System V init script)
#   18. a file under /etc/sudoers.d/             (T1548.003, a sudo rule)
#
# Safety: nothing is written that any of these readers acts on. A new file is empty and
# named `synthaea-scenario-<pid>.marker` (pam_synthaea-scenario-<pid>.so for the module):
# ld.so.conf.d reads `*.conf` only, udev `*.rules`, autostart `*.desktop`, sudo skips a name
# with a dot, no PAM service, unit or init script is named that, the PAM module is
# referenced by no configuration, and systemd skips a generator that is not executable. An
# existing file (/etc/profile, ~/.profile, /etc/rc.local, /etc/ld.so.preload, ...) is opened
# for append and nothing is written, so its content and modification time do not change. A
# file or directory the scenario created is removed on exit. An empty /etc/ld.so.preload
# preloads nothing; an empty non-executable /etc/rc.local is not run.
#
# Expected: see persistence-paths.yaml (one alert per step, eighteen in all).
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: sudo ./scenarios/linux/persistence-paths.sh
#   3) expected in terminal A: eighteen "write to a known persistence path" alerts

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_root "it writes under /etc, /usr/lib and root's home"
require_command find

PAM_MODULE_DIR=""
for lib in /lib /lib64 /usr/lib /usr/lib64; do
    found="$(find "$lib" -maxdepth 3 -name pam_unix.so -print -quit 2>/dev/null || true)"
    if [ -n "$found" ]; then
        PAM_MODULE_DIR="$(dirname "$found")"
        break
    fi
done
[ -n "$PAM_MODULE_DIR" ] || die_precondition "no pam_unix.so found: PAM is not installed"
# /etc/init.d is not required: the RHEL family (Rocky 9, Fedora) keeps System V scripts in
# /etc/rc.d/init.d and has no /etc/init.d, so step 17 creates it (new_marker) and removes it
# again on exit, as it does for the other directories it adds.
for dir in /etc/ld.so.conf.d /etc/pam.d /usr/lib/systemd/system /etc/udev/rules.d \
    /etc/sudoers.d; do
    [ -d "$dir" ] || die_precondition "$dir does not exist on this host"
done

NAME="synthaea-scenario-$$.marker"

remove_if_present() { [ -e "$1" ] && rm -f "$1"; true; }

# touch_existing_or_new PATH — open PATH for append and write nothing. A file that was not
# there is created empty and removed on exit; one that was keeps its content and times.
touch_existing_or_new() {
    if [ ! -e "$1" ]; then
        add_cleanup remove_if_present "$1"
    fi
    : >> "$1"
}

# new_marker DIR [FILE_NAME] — create an empty file in DIR, removed on exit. DIR is created
# (and removed on exit, when left empty) if it is missing.
new_marker() {
    local dir=$1 target="$1/${2:-$NAME}" missing=() parent
    parent=$dir
    while [ ! -d "$parent" ]; do
        missing+=("$parent")
        parent="$(dirname "$parent")"
    done
    if [ ${#missing[@]} -gt 0 ]; then
        mkdir -p "$dir"
        add_cleanup remove_empty_dirs "${missing[@]}"
    fi
    [ -e "$target" ] && die_precondition "$target already exists"
    add_cleanup remove_if_present "$target"
    : > "$target"
}

say " 1/18 /etc/ld.so.preload (T1574.006)..."
touch_existing_or_new /etc/ld.so.preload
say " 2/18 /etc/ld.so.conf.d/$NAME (T1574.006)..."
new_marker /etc/ld.so.conf.d
say " 3/18 /etc/pam.d/$NAME (T1556.003)..."
new_marker /etc/pam.d
say " 4/18 $PAM_MODULE_DIR/pam_synthaea-scenario-$$.so (T1556.003)..."
new_marker "$PAM_MODULE_DIR" "pam_synthaea-scenario-$$.so"
say " 5/18 /usr/lib/systemd/system/$NAME (T1543.002)..."
new_marker /usr/lib/systemd/system
say " 6/18 /etc/systemd/user/$NAME (T1543.002)..."
new_marker /etc/systemd/user
say " 7/18 $HOME/.config/systemd/user/$NAME (T1543.002)..."
new_marker "$HOME/.config/systemd/user"
say " 8/18 /etc/systemd/system-generators/$NAME (T1543.002, not executable)..."
new_marker /etc/systemd/system-generators
say " 9/18 $HOME/.profile (T1546.004)..."
touch_existing_or_new "$HOME/.profile"
say "10/18 $HOME/.bash_profile (T1546.004)..."
touch_existing_or_new "$HOME/.bash_profile"
say "11/18 $HOME/.bash_login (T1546.004)..."
touch_existing_or_new "$HOME/.bash_login"
say "12/18 $HOME/.bash_logout (T1546.004)..."
touch_existing_or_new "$HOME/.bash_logout"
say "13/18 /etc/profile (T1546.004)..."
touch_existing_or_new /etc/profile
say "14/18 /etc/udev/rules.d/$NAME (T1546.017)..."
new_marker /etc/udev/rules.d
say "15/18 $HOME/.config/autostart/$NAME (T1547.013)..."
new_marker "$HOME/.config/autostart"
say "16/18 /etc/rc.local (T1037.004)..."
touch_existing_or_new /etc/rc.local
say "17/18 /etc/init.d/$NAME (T1037)..."
new_marker /etc/init.d
say "18/18 /etc/sudoers.d/$NAME (T1548.003)..."
new_marker /etc/sudoers.d

done_msg "eighteen persistence-path alerts (see persistence-paths.yaml)"
