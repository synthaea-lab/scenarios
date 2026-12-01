#!/usr/bin/env bash
# Benign multi-file developer build (no technique; the no-false-kills corpus, roadmap.md Sec 2).
#
# Compiling software is a classic false-positive source: a compiler writes brand-new
# executables and the build then runs one, structurally the same as a dropper writing and
# executing a payload. benign-build already exercises the single-file hello-world case; this
# exercises the larger shape a real project has -- a multi-file C program cloned from a git
# repository and built with make, where cc is invoked once per translation unit, many object
# files are written and then linked. More process exec and more file-write volume from one
# `make`, which is where a per-process or per-write heuristic is most likely to misfire. It
# builds everything under one work directory in $HOME, runs the binary once, and removes the
# directory on exit. It must raise NOTHING.
#
# A benign scenario is the inverse of an attack scenario: its sidecar lists no expected
# detection, so every alert the agent raises is reported as a false-positive finding.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/benign-git-build.sh
#   3) expected in terminal A: no alert.

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_command git "the scenario clones a local repository"
require_command make "the scenario builds with make"
require_command cc "the scenario compiles C sources"

# One throwaway directory under the user's home, removed on exit by make_workdir. A real
# developer's build tree lives in their home, not in /tmp.
make_workdir WORK "$HOME" synthaea-scenario-benign-git-build-
REPO="$WORK/calc.git"
CLONE="$WORK/calc"

say "Creating a local multi-file C project in a git repository..."
mkdir -p "$REPO"

cat > "$REPO/operations.h" <<'H'
#ifndef OPERATIONS_H
#define OPERATIONS_H

int add(int left, int right);
int subtract(int left, int right);
int multiply(int left, int right);

#endif
H

cat > "$REPO/add.c" <<'C'
#include "operations.h"

int add(int left, int right)
{
    return left + right;
}
C

cat > "$REPO/subtract.c" <<'C'
#include "operations.h"

int subtract(int left, int right)
{
    return left - right;
}
C

cat > "$REPO/multiply.c" <<'C'
#include "operations.h"

int multiply(int left, int right)
{
    return left * right;
}
C

cat > "$REPO/main.c" <<'C'
#include <stdio.h>

#include "operations.h"

int main(void)
{
    printf("%d %d %d\n", add(2, 3), subtract(5, 1), multiply(4, 6));
    return 0;
}
C

# A real Makefile with per-object rules, so make runs cc once per source and then links. The
# recipe lines must start with a real tab, so printf builds the Makefile rather than a
# space-indented heredoc.
# shellcheck disable=SC2016  # $(OBJECTS), $(CC) and the automatic $@/$^/$< are literal Makefile syntax
{
    printf 'OBJECTS = main.o add.o subtract.o multiply.o\n\n'
    printf 'calc: $(OBJECTS)\n'
    printf '\t$(CC) -o $@ $^\n\n'
    printf '%%.o: %%.c operations.h\n'
    printf '\t$(CC) -O2 -Wall -c -o $@ $<\n'
} > "$REPO/Makefile"

# A self-contained identity and no signing, so the commit needs no global git configuration.
git -C "$REPO" init -q
git -C "$REPO" config user.email scenario@synthaea.invalid
git -C "$REPO" config user.name "Synthaea Scenario"
git -C "$REPO" config commit.gpgsign false
git -C "$REPO" add -A
git -C "$REPO" commit -q -m "calc"

say "Cloning the repository and building it with make..."
git clone -q "$REPO" "$CLONE"
make -C "$CLONE"

say "Running the freshly built binary once..."
"$CLONE/calc" >/dev/null

done_msg "no alert (an ordinary multi-file source checkout, compile and run)"
