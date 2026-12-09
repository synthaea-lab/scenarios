#!/usr/bin/env bash
# Seven ways to load a shared object from /tmp through the dynamic linker while the value of
# LD_PRELOAD, LD_AUDIT or LD_LIBRARY_PATH looks trusted (T1574.006).
#
# ld-preload-hijack.sh and ld-audit-hijack.sh set one plain value that points into /tmp. The
# first version of check_ld_preload_hijack (agent crates/rules/src/stateless/
# privilege_escalation.rs) trusted every one of the values below, so none raised an alert
# although the library loaded each time:
#
#   relative   LD_PRELOAD=./evil.so           a path with a `/` that is not absolute is resolved
#                                             against the working directory
#   dotdot     LD_PRELOAD=/usr/lib/../../tmp/..  starts with a trusted prefix, resolves to /tmp
#   space      LD_PRELOAD="<trusted> <evil>"  the loader splits the list on spaces as well as colons
#   bare       LD_PRELOAD=evil.so + LD_LIBRARY_PATH=<dir in /tmp>
#                                             a bare name is searched in LD_LIBRARY_PATH first
#   audit      LD_PRELOAD=<trusted> + LD_AUDIT=<evil>
#                                             the check judged the first of the two names only
#   repeated   LD_PRELOAD set twice, trusted first
#                                             glibc loads the last value, musl the first, and the
#                                             probe keeps the last and flags the repeat
#   cut        LD_PRELOAD=<trusted path of 250+ bytes>:<evil>
#                                             the probe's slot holds 245 bytes of value, so the
#                                             evil entry was never seen
#
# Each variant is one exec of /bin/true (it exits at once: the environment is read in the
# probe, not from /proc), so each must raise exactly one T1574.006. Two control execs with
# ordinary trusted values (control-trusted, control-bare) must raise none. The library only proves it
# was loaded, by appending a line to a marker file: no symbol is hooked, nothing is hidden.
#
# What this does not cover: an environment of more than 128 entries (the probe stops scanning and
# falls back to /proc, which a process that already exited cannot answer), and LD_LIBRARY_PATH
# alone, which no rule judges. See the agent's docs/sensors/linux/wire-format.md.
#
# glibc only for `audit` (musl ignores LD_AUDIT); the others also work on musl. A variant whose
# marker line is missing is reported as a warning, not a failure: the alert is what is checked.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/ld-preload-evasion.sh (no root needed)
#   3) expected in terminal A: seven T1574.006 alerts, one per variant

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_command cc "install a C compiler: Debian apt install build-essential, Fedora dnf install gcc"

# Always under /tmp, whatever TMPDIR says: the rule never trusts /tmp, whatever /etc/ld.so.conf
# lists. The sources sit in a named sub-directory, not in /tmp itself, so the compile does not
# look like a dropped source (compile_dropped_source, T1027.004).
make_workdir DIR /tmp synthaea-ldevasion-
MARKER="$DIR/loaded.log"

cat > "$DIR/evil.c" <<'C'
/* Proves the library was loaded, by appending the variant name to a marker file: nothing else.
 * No hooked symbols, no process/file/network hiding, no backdoor. */
#include <stdio.h>
#include <stdlib.h>
__attribute__((constructor))
static void mark_loaded(void) {
    const char *marker = getenv("SYNTHAEA_MARKER");
    const char *variant = getenv("SYNTHAEA_VARIANT");
    FILE *f = marker ? fopen(marker, "a") : NULL;
    if (f) {
        fprintf(f, "%s\n", variant ? variant : "?");
        fclose(f);
    }
}
C

# Runs /bin/true with the environment given as arguments, an entry repeated as given: `env`
# would merge two LD_PRELOAD entries into one, and bash cannot set one name twice.
cat > "$DIR/exec_env.c" <<'C'
#include <unistd.h>
int main(int argc, char **argv) {
    (void)argc;
    char *av[] = {"true", NULL};
    execve("/bin/true", av, argv + 1);
    return 1;
}
C

say "Compiling the benign library and the exec helper in $DIR..."
cc -fPIC -shared -o "$DIR/evil.so" "$DIR/evil.c"
cc -o "$DIR/exec_env" "$DIR/exec_env.c"

EVIL="$DIR/evil.so"
# A trusted path that need not exist: the loader reports it and goes on to the next entry.
GHOST=/usr/lib/libsynthaea-ghost.so
FAILED=0
VARIANTS=0

# variant <name> <command...>: one exec of /bin/true with the environment the command sets.
variant() {
    local name=$1
    shift
    VARIANTS=$((VARIANTS + 1))
    say "Variant $name"
    "$@" 2>/dev/null || true
    sleep 0.3
}

in_dir() { (cd "$DIR" && "$@"); }
true_with() { SYNTHAEA_MARKER="$MARKER" env "$@" /bin/true; }

variant relative in_dir env SYNTHAEA_MARKER="$MARKER" SYNTHAEA_VARIANT=relative \
    LD_PRELOAD=./evil.so /bin/true

variant dotdot true_with SYNTHAEA_VARIANT=dotdot "LD_PRELOAD=/usr/lib/../..$EVIL"

variant space true_with SYNTHAEA_VARIANT=space "LD_PRELOAD=$GHOST $EVIL"

variant bare true_with SYNTHAEA_VARIANT=bare "LD_LIBRARY_PATH=$DIR" LD_PRELOAD=evil.so

variant audit true_with SYNTHAEA_VARIANT=audit "LD_PRELOAD=$GHOST" "LD_AUDIT=$EVIL"

variant repeated "$DIR/exec_env" "SYNTHAEA_MARKER=$MARKER" SYNTHAEA_VARIANT=repeated \
    "LD_PRELOAD=$GHOST" "LD_PRELOAD=$EVIL"

PAD=$(printf 'a%.0s' $(seq 1 250))
variant cut true_with SYNTHAEA_VARIANT=cut "LD_PRELOAD=/usr/lib/$PAD:$EVIL"

# Controls: ordinary values that must stay silent. They share the exec, the helper and the
# environment shape of the variants above, so a check that alerts on everything cannot pass.
# A trusted library that really exists, and the bare name of it with a trusted LD_LIBRARY_PATH.
# ldconfig is in /sbin, not on an ordinary user's PATH on Debian; its lines start with a tab.
LDCONFIG=$(command -v ldconfig || echo /sbin/ldconfig)
REAL=$("$LDCONFIG" -p 2>/dev/null | awk '/[[:space:]]libm\.so\.6 / { print $NF; exit }' || true)
[ -n "$REAL" ] && [ -e "$REAL" ] || REAL=$GHOST
variant control-trusted true_with SYNTHAEA_VARIANT=control-trusted "LD_PRELOAD=$REAL"
variant control-bare true_with SYNTHAEA_VARIANT=control-bare \
    "LD_LIBRARY_PATH=$(dirname "$REAL")" LD_PRELOAD="$(basename "$REAL")"

for name in relative dotdot space bare audit repeated cut; do
    if grep -qx "$name" "$MARKER" 2>/dev/null; then
        say "  $name: the library loaded"
    else
        echo "WARNING: $name: no marker line, the library may not have loaded here." >&2
        FAILED=$((FAILED + 1))
    fi
done
say "$VARIANTS execs run (7 variants, 2 controls), $FAILED variants without a marker line."

done_msg "seven T1574.006 alerts"
