#!/usr/bin/env bash
# Compile after delivery scenario (T1027.004, Obfuscated Files or Information: Compile After
# Delivery): C source dropped in /tmp, once directly and once under a dot-named directory, then
# compiled on the host and run.
#
# The Sigma rule compile_dropped_source (rules repo, sigma/linux/compile_dropped_source.yml)
# reports the compiler proper (cc1 under gcc and cc, clang, tcc) compiling a source that sits
# directly in /tmp or /var/tmp, under a dot-named directory there, or under /dev/shm. Source
# passes filters that look for executables, and the binary only exists once built on the host.
#
# Safety: the source only prints a line. The binaries are written to a work directory under
# $HOME (not /tmp, so the temp-directory execution rules do not fire on them) and run once. The
# sources, the dot-named directory and the work directory are removed on exit. No root needed.
#
# Exactly two alerts: one per compile.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/compile-after-delivery.sh
#   3) expected in terminal A: T1027.004 — Source Compiled from a Temporary Directory, twice

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_command cc "the scenario compiles C sources"
[ -n "${HOME:-}" ] && [ -d "$HOME" ] || die_precondition "HOME is not a directory"

make_workdir WORK "$HOME" .synthaea-scenario-compile-
make_workdir HIDDEN /tmp .synthaea-scenario-compile-
FLAT=$(mktemp /tmp/synthaea-scenario-compile-XXXXXX.c) \
    || { echo "ERROR: cannot create a source file in /tmp" >&2; exit 1; }
add_cleanup rm -f "$FLAT"

SOURCE='#include <stdio.h>
int main(void) { puts("synthaea scenario: compiled after delivery"); return 0; }
'
printf '%s' "$SOURCE" > "$FLAT"
printf '%s' "$SOURCE" > "$HIDDEN/stage.c"

say "Compiling a source dropped directly in /tmp (T1027.004)..."
cc -o "$WORK/flat" "$FLAT"
say "Compiling a source dropped under a dot-named directory in /tmp (T1027.004)..."
cc -o "$WORK/hidden" "$HIDDEN/stage.c"

"$WORK/flat" > "$WORK/flat.out" || check_fail "the binary built from $FLAT did not run"
"$WORK/hidden" > "$WORK/hidden.out" || check_fail "the binary built from $HIDDEN/stage.c did not run"
grep -q 'compiled after delivery' "$WORK/flat.out" "$WORK/hidden.out" \
    || check_fail "the built binaries did not print their line"

done_msg "two T1027.004 alerts from the Sigma rule compile_dropped_source"
exit_with_checks "OK: both sources compiled and ran"
