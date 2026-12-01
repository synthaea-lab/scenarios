#!/usr/bin/env bash
# Benign developer build (no technique; the no-false-kills corpus, roadmap.md Sec 2).
#
# Compiling software is among the most common things a developer's machine does, and it is a
# classic false-positive source: a compiler writes a brand-new executable and the build then
# runs it, which is structurally the same as a dropper writing and executing a payload. This
# creates a tiny C "hello world" in a throwaway git repository, clones it the way a build
# pipeline would, builds it with make/cc, and runs the resulting binary once. Everything
# happens under one work directory that is removed on exit, so nothing is left behind. It must
# raise NOTHING.
#
# A benign scenario is the inverse of an attack scenario: its sidecar lists no expected
# detection, so every alert the agent raises is reported as a false-positive finding.
#
# Usage:
#   1) terminal A: sudo target/release/agent run
#   2) terminal B: ./scenarios/linux/benign-build.sh
#   3) expected in terminal A: no alert.

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_command git "the scenario clones a local repository"
require_command make "the scenario builds with make"
require_command cc "the scenario compiles a C program"

# One throwaway directory under the user's home, removed on exit by make_workdir. A real
# developer's build tree lives in their home, not in /tmp.
make_workdir WORK "$HOME" synthaea-scenario-benign-build-
REPO="$WORK/hello.git"
CLONE="$WORK/hello"

say "Creating a local git repository with a hello-world program..."
mkdir -p "$REPO"
cat > "$REPO/hello.c" <<'C'
#include <stdio.h>

int main(void)
{
    puts("hello from the synthaea benign build scenario");
    return 0;
}
C
# The recipe line must start with a real tab, so printf builds the Makefile rather than a
# space-indented heredoc.
{
    printf 'hello: hello.c\n'
    # shellcheck disable=SC2016  # $(CC) is literal Makefile syntax, not a shell expansion
    printf '\t$(CC) -O2 -o hello hello.c\n'
} > "$REPO/Makefile"

# A self-contained identity and no signing, so the commit needs no global git configuration.
git -C "$REPO" init -q
git -C "$REPO" config user.email scenario@synthaea.invalid
git -C "$REPO" config user.name "Synthaea Scenario"
git -C "$REPO" config commit.gpgsign false
git -C "$REPO" add -A
git -C "$REPO" commit -q -m "hello world"

say "Cloning the repository and building it with make..."
# The clone is a new repository with no user.email, and `git clone` writes a reflog entry, which
# needs a committer identity. Without one git derives the address from the machine's name, and
# where that name is not in /etc/hosts (Rocky and other RHEL images) it asks the DNS resolver:
# a spawned process with a network connection, which the agent reports as T1059/T1071. The same
# identity as the source repository, given for this command only, keeps the clone off the network.
git -c user.email=scenario@synthaea.invalid -c user.name="Synthaea Scenario" \
  clone -q "$REPO" "$CLONE"
make -C "$CLONE"

say "Running the freshly built binary once..."
"$CLONE/hello"

done_msg "no alert (an ordinary source checkout, compile and run)"
