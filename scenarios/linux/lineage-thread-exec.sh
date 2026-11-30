#!/usr/bin/env bash
# Parent lineage across an execve from a non-leader thread (agent#376).
#
# Shape: a process named like a web server (`/tmp/nginx`, a copy of a real shell, as in
# lineage.sh) starts a small helper; a second thread of the helper, not its main thread,
# execs /bin/sh. The shell keeps the helper's process id, so its parent is still `nginx`, and
# check_web_server_spawns_shell fires only if the sensor still knows that parent.
#
# Why a thread: the kernel's de_thread makes the old leader thread exit before the execing
# thread takes over the process id. A sensor that drops a process's lineage when its leader
# thread exits, instead of when its last thread does, reports the shell with ppid 0, and the
# web-server alert never fires. lineage.sh execs from the main thread, so it cannot see this.
#
# The helper is compiled here because a shell cannot exec from a second thread. Its main thread
# only waits in pthread_join; the worker's execv replaces the whole process.
#
# Usage:
#   1) terminal A: sudo target/release/agent run --events events.jsonl --alerts alerts.ndjson
#   2) terminal B: ./scenarios/lineage-thread-exec.sh
#   3) expected: one T1059 web-server alert per iteration, with the shell's ppid equal to the
#      `nginx` pid. No alert means the lineage is lost on a non-leader exec.

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

require_command cc "install a C compiler: Debian apt install build-essential, Fedora dnf install gcc"

# Fixed path, as in lineage.sh: the comm is the file name, and the rules never trust /tmp.
FAKE_WEBSERVER=/tmp/nginx
ITERATIONS=3

make_workdir DIR /tmp synthaea-threxec-
# Not named `thread-exec`: its command line would read `thread-exec /bin/sh`, which contains the
# GTFOBins rule's `-exec /bin/sh` and raises a breakout alert the scenario does not simulate.
SRC="$DIR/exec-from-thread.c"
HELPER="$DIR/exec-from-thread"

cat > "$SRC" <<'C'
/* Execs argv[1..] from a second thread; the main thread only waits for it. */
#include <pthread.h>
#include <stdio.h>
#include <unistd.h>

static char **command;

static void *exec_from_worker(void *unused) {
    (void)unused;
    execv(command[0], command);
    perror("execv");
    _exit(127);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s PATH [ARG...]\n", argv[0]);
        return 2;
    }
    command = argv + 1;
    pthread_t worker;
    if (pthread_create(&worker, NULL, exec_from_worker, NULL) != 0) {
        perror("pthread_create");
        return 1;
    }
    pthread_join(worker, NULL);
    return 1;
}
C

say "Compiling the exec-from-thread helper ($HELPER)..."
cc -pthread -o "$HELPER" "$SRC"

add_cleanup rm -f "$FAKE_WEBSERVER"
make_fake_webserver "$FAKE_WEBSERVER"

say "Running $ITERATIONS shells exec'd by a second thread of a child of 'nginx'..."
for i in $(seq 1 "$ITERATIONS"); do
    # `; true` keeps the nginx shell from exec'ing the helper in place: the helper must be its
    # child, so the shell the helper becomes has nginx as its parent.
    "$FAKE_WEBSERVER" -c "\"$HELPER\" /bin/sh -c 'id >/dev/null'; true"
    say "  iteration $i done"
    sleep 1
done

done_msg "one T1059 alert per iteration, which means lineage survives a non-leader execve" \
    "($(uname -r)); no alert means agent#376 has regressed"
