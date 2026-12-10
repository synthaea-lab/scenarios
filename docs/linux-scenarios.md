# Linux scenarios

This page explains each Linux scenario: the stimulus, the agent mechanism it exercises, why the
script is shaped the way it is, and its expectations. The short table form, with requirements, is
the [catalog](../scenarios/README.md). Agent source paths below link into
[synthaea-lab/agent](https://github.com/synthaea-lab/agent).

Expectations are written `technique ×min_count(+tolerance)`, as the rig prints them. Unless noted,
a scenario runs as an ordinary user against `agent run --standalone`, and the rig runs it in its
`default` set.

The rules named below live in the agent's `rules` crate, either in
[`stateless/`](https://github.com/synthaea-lab/agent/tree/main/crates/rules/src/stateless) (one
event, one verdict, one file per tactic) or in `state.rs` and its `*_state.rs` siblings
(`RuleState`: windows, counters, per-pid memory); correlation rules live in the correlator. The agent's
[rules](https://github.com/synthaea-lab/agent/blob/main/docs/detection/rules.md) and
[correlation](https://github.com/synthaea-lab/agent/blob/main/docs/correlation.md) pages describe
them.

| Function | Source |
| --- | --- |
| `check_base64_decode` | [`crates/rules/src/stateless/execution.rs`](https://github.com/synthaea-lab/agent/blob/main/crates/rules/src/stateless/execution.rs) |
| `check_download_then_exec` | [`crates/rules/src/download_state.rs`](https://github.com/synthaea-lab/agent/blob/main/crates/rules/src/download_state.rs) |
| `check_truncated_cmdline` | [`crates/rules/src/stateless/defense_evasion.rs`](https://github.com/synthaea-lab/agent/blob/main/crates/rules/src/stateless/defense_evasion.rs) |
| `check_ld_preload_hijack` | [`crates/rules/src/stateless/privilege_escalation.rs`](https://github.com/synthaea-lab/agent/blob/main/crates/rules/src/stateless/privilege_escalation.rs) |
| `check_persistence_write` | [`crates/rules/src/stateless/persistence.rs`](https://github.com/synthaea-lab/agent/blob/main/crates/rules/src/stateless/persistence.rs) |
| `check_log_file_delete`, `check_log_clear_exec`, `evaluate_file_set_time` | [`crates/rules/src/stateless/indicator_removal.rs`](https://github.com/synthaea-lab/agent/blob/main/crates/rules/src/stateless/indicator_removal.rs) |
| `check_security_process_signal` | [`crates/rules/src/stateless/impair_defenses.rs`](https://github.com/synthaea-lab/agent/blob/main/crates/rules/src/stateless/impair_defenses.rs) |
| `check_web_server_spawns_shell` | [`crates/rules/src/state.rs`](https://github.com/synthaea-lab/agent/blob/main/crates/rules/src/state.rs) |
| `check_beacon` | [`crates/rules/src/network_state.rs`](https://github.com/synthaea-lab/agent/blob/main/crates/rules/src/network_state.rs) |
| `check_mass_rename_pattern` | [`crates/rules/src/impact_state.rs`](https://github.com/synthaea-lab/agent/blob/main/crates/rules/src/impact_state.rs) |
| `check_listen_port_drift` | [`crates/rules/src/drift_state.rs`](https://github.com/synthaea-lab/agent/blob/main/crates/rules/src/drift_state.rs) |
| `on_auth` (brute force) | [`crates/rules/src/auth_state.rs`](https://github.com/synthaea-lab/agent/blob/main/crates/rules/src/auth_state.rs) |
| `rule_respawn_connect`, `rule_spawn_connect`, `rule_spawn_connect_filewrite`, `rule_dns_exfil`, `rule_web_request_shell` | [`crates/correlator/src/rules.rs`](https://github.com/synthaea-lab/agent/blob/main/crates/correlator/src/rules.rs) |
| The ransomware reflex | [`crates/rules/src/ransomware_join.rs`](https://github.com/synthaea-lab/agent/blob/main/crates/rules/src/ransomware_join.rs) |

The `rule:` comments inside the sidecars were written with the sidecar and are frozen with its
bytes ([sidecar-format.md](sidecar-format.md#hash-binding)), so some name a file the agent has
since split (`stateless.rs`, or `state.rs` for a rule now in a `*_state.rs` file). The table
above is the current location.

## Process and command line

### `lineage.sh`

[Script](../scenarios/linux/lineage.sh) · [sidecar](../scenarios/linux/lineage.yaml) · `T1059 ×3`

A copy of a real shell binary named `/tmp/nginx` runs a shell that runs `id`, three times, one
second apart. `check_web_server_spawns_shell` fires only if the child's parent pid resolves to the
process named `nginx`, so the alert proves that the sensor's process lineage is right on this
kernel ([process context](https://github.com/synthaea-lab/agent/blob/main/docs/sensors/linux/process-context.md)).
A broken lineage gives no alert at all, not a wrong one.

Shape decisions, all in [`lib/common.sh`](../lib/common.sh):

- The kernel takes a process's `comm` from the name of the executed file, so a copy of `/bin/sh`
  named `nginx` is a process named `nginx` (`make_fake_webserver`).
- On busybox systems `/bin/sh` is the multi-call binary, which dispatches on its own name and
  fails as `nginx`; the helper copies `$BASH` instead.
- Bash and dash execute a `-c` body consisting of one simple command in place instead of forking,
  which would make the leaf a child of the scenario rather than of `nginx`. The inner command is
  therefore wrapped in an explicit subshell, `(/bin/sh -c "id >/dev/null")` (`spawn_shells_from`).
- The fake parent sits at the fixed path `/tmp/nginx`, which its exec events name, so
  a run is easy to find in `events.jsonl`.

### `lineage-thread-exec.sh`

[Script](../scenarios/linux/lineage-thread-exec.sh) · [sidecar](../scenarios/linux/lineage-thread-exec.yaml) ·
`T1059 ×3`

`lineage.sh` again, with one change: the shell is exec'd by a second thread. `/tmp/nginx` starts
a small helper, compiled by the script, whose main thread only waits while a worker thread execs
`/bin/sh`. The shell keeps the helper's process id, so its parent is still `nginx`, and
`check_web_server_spawns_shell` fires only if the sensor still knows that parent.

The kernel makes the old leader thread exit (`de_thread`) before the execing thread takes over
the process id. A sensor that drops a process's lineage when its leader thread exits, instead of
when its last thread does, reports the shell with parent pid 0 and raises nothing
([agent#376](https://github.com/synthaea-lab/agent/issues/376)). `lineage.sh` execs from the main
thread and cannot see that difference.

- A shell cannot exec from a second thread, hence the C helper; the scenario needs `cc`.
- The `nginx` shell runs `"$HELPER" ...; true`: with a single command it would exec the helper in
  place, and the shell would then have the scenario, not `nginx`, as its parent.

### `argv.sh`

[Script](../scenarios/linux/argv.sh) · [sidecar](../scenarios/linux/argv.yaml) · `T1059.004 ×6`

Three `sh -c` one-liners containing `base64 -d`. `check_base64_decode` matches a substring of the
command line, so it fires only if the agent captured the argument vector. Two processes of each
iteration carry the decode, the shell and its `base64 -d` child, hence six alerts. The exec probe
reads argv in the kernel; where it cannot, the sensor reads `/proc/<pid>/cmdline` when it drains
the event, and a process gone within those few milliseconds shows an empty command line. Each
one-liner therefore starts with `sleep 0.2`, and its pipeline delays the `echo` so the child
stays alive too: the scenario measures capture fidelity, not that race.

### `argv-padding.sh`

[Script](../scenarios/linux/argv-padding.sh) · [sidecar](../scenarios/linux/argv-padding.yaml) ·
`T1027.010 ×1`

Runs `sh -c` with a script of about 12 KiB: 8 KiB of no-op `:` padding, the command, then 4 KiB
more padding. Past 4 KiB the eBPF probe keeps only the first 3,072 and the last 1,024 bytes of an
argument block, so the command falls in the bytes left out, where no content rule
can see it. `check_truncated_cmdline` alerts on the cut itself, at Low because the probe
measured it. The padding is built with `printf -v`, a builtin, so no other exec carries a long
command line. When the probe's read fails and userspace reads `/proc` instead, the script fits and
there is no alert.

### `encoded-stager.sh`

[Script](../scenarios/linux/encoded-stager.sh) · [sidecar](../scenarios/linux/encoded-stager.yaml) ·
`T1059.004 ×1`

Writes a base64 blob to a file in a fresh `mktemp -d` directory, decodes it with
`base64 --decode` and pipes the result into `sh`; the decoded script only prints a line. This is
the staged shape of `argv.sh`'s one-liner: the long decode flag, and no `sh -c` wrapper, so
`base64` is the only exec `check_base64_decode` matches. The blob is a constant in the script:
encoding it at run time would add a `base64` exec whose work-directory path can contain `-d`,
a second match that would come and go between runs.

### `ld-preload-hijack.sh`

[Script](../scenarios/linux/ld-preload-hijack.sh) · [sidecar](../scenarios/linux/ld-preload-hijack.yaml) ·
`T1574.006 ×1` · needs `cc`

Compiles a shared object whose only code is a constructor that writes a marker file, then runs
`LD_PRELOAD=/tmp/edr-test-preload.so sleep 0.3`. `check_ld_preload_hijack` fires when the
`LD_PRELOAD` or `LD_AUDIT` value captured from `/proc/<pid>/environ` points outside the dynamic
linker's trust set ([`ld_trust.rs`](https://github.com/synthaea-lab/agent/blob/main/crates/rules/src/ld_trust.rs):
the standard library directories plus what `/etc/ld.so.conf` declares, with `/tmp`, `/var/tmp` and
`/dev/shm` never trusted).

The variable is set on a single `sleep` rather than on a `sh -c` wrapper: a wrapper would carry
`LD_PRELOAD` on two execs and make the count 1 or 2 depending on drain timing. The paths are
fixed because the marker path is compiled into the library and the alert names the library path.
The C source is the exception: it sits in a named `mktemp -d` subdirectory of `/tmp`, because a source compiled
directly from `/tmp` is what `compile_dropped_source` reports (`T1027.004`, owned by `compile-after-delivery`).
The script warns if the marker is missing, which means the library did not load.

### `ld-preload-evasion.sh`

[Script](../scenarios/linux/ld-preload-evasion.sh) · [sidecar](../scenarios/linux/ld-preload-evasion.yaml) ·
`T1574.006 ×7` · needs `cc`

The first version of `check_ld_preload_hijack` trusted any value that began with a trusted prefix
or had no leading `/`, and judged only the first of `LD_PRELOAD` and `LD_AUDIT` it found. This
scenario runs `/bin/true` seven times, each with an environment that loads a library from `/tmp`
and that version let through: a relative path (`./evil.so`), a `..` out of a trusted prefix
(`/usr/lib/../..<dir>/evil.so`), a space-separated list, a bare name with `LD_LIBRARY_PATH` on the
work directory, a trusted `LD_PRELOAD` next to a hostile `LD_AUDIT`, `LD_PRELOAD` set twice
(glibc loads the last, musl the first, the probe keeps the last and flags the repeat), and a value longer than the
sensor's 245-byte capture slot with the hostile entry past the cut. Each must raise one alert.

`/bin/true` exits at once, so the environment has to come from the probe at exec time, not from
`/proc`. The repeated name needs a helper (`exec_env.c`, `execve` with the environment as given):
`env` and the shell both merge two entries of one name. The work directory is a named sub-directory
of `/tmp` for the reason given under `ld-preload-hijack.sh`. A variant whose marker line is
missing is a warning (the alert is what is checked).

Not covered, on purpose: an environment of more than 128 entries (the probe stops scanning and
reads `/proc`, which an exited process cannot answer) and `LD_LIBRARY_PATH` alone (no rule judges it).

### `ld-audit-hijack.sh`

[Script](../scenarios/linux/ld-audit-hijack.sh) · [sidecar](../scenarios/linux/ld-audit-hijack.yaml) ·
`T1574.006 ×1` · `cc`; glibc for the library to load

Compiles an rtld-audit library whose only entry point, `la_version`, writes a marker file, then
runs `sleep` with `LD_AUDIT` pointing at it under `/tmp`. `LD_AUDIT` is the quieter sibling of
`LD_PRELOAD`: the linker loads the library before any other object, and it is seen far less
often. `check_ld_preload_hijack` reads both variables from the exec's captured security
environment, and `/tmp` is never in the trust set. `sleep` is the only exec carrying the variable,
so there is one alert. musl's dynamic linker ignores `LD_AUDIT`. There the alert is the same, since
the variable is still captured, but the script warns that the marker is missing.

### `pid-reuse.sh`

[Script](../scenarios/linux/pid-reuse.sh) · [sidecar](../scenarios/linux/pid-reuse.yaml) · `T1486 ×1` · root,
`python3`

The mass-rename rule exempts a real `sed -i.bak`, which legitimately renames many files. To do so
the agent remembers which image each pid executed. This scenario checks that the memory does not
outlive the process: it runs a real `/bin/sed`, then writes `pid - 1` to
`/proc/sys/kernel/ns_last_pid` so the next fork receives the same pid, and that child sets its
`comm` to `sed` with `prctl` and renames 22 throwaway files with a `.bak` suffix. The agent must
treat it as a new process and raise `T1486`.

The child touches nothing unless it really received the recycled pid; otherwise a failed attempt
would consume the files and could raise `T1486` anyway, making a failure look like a pass. It
retries up to 50 times, since any other fork on the machine can take the number.

`pid-reuse.sh real` is the control: a real `sed -i.bak` over the same files, which must raise
nothing. The sidecar covers the default `recycled` mode.

## Network

### `beacon.sh`

[Script](../scenarios/linux/beacon.sh) · [sidecar](../scenarios/linux/beacon.yaml) ·
`T1071/T1041 ×1`, `T1059/T1071 ×1(+20)`, `T1571 ×1` (the scenario's own listener) · needs `nc`

Four `nc` connections to a loopback listener on port 4444, two seconds apart. `check_beacon`
fires once the same `(comm, destination, port)` reaches three connections in 60 seconds on a
non-standard port, and is deduplicated per window, hence exactly one. The four clients share the
script as parent and each connects, which also satisfies the correlator's `rule_respawn_connect`
(grouped by parent and `comm`); that rule is not deduplicated, so its count varies with timing.

### `respawn-beacon.sh`

[Script](../scenarios/linux/respawn-beacon.sh) · [sidecar](../scenarios/linux/respawn-beacon.yaml) ·
`T1071/T1041 ×1`, `T1059/T1071 ×1(+20)`, `T1571 ×1` (the scenario's own listener) · needs `nc`

A listener on port 4445 that restarts after every accepted connection, each time as a new pid,
and four client connections one second apart. It is the shape of an implant that respawns after
each beacon. Both alerts fire, for the same reasons as in `beacon.sh`: `check_beacon` keys on the
client's destination, not on any pid, and `rule_respawn_connect` groups by parent and `comm`, so
a new pid per respawn does not hide the pattern.

### `dropper-chain.sh`

[Script](../scenarios/linux/dropper-chain.sh) · [sidecar](../scenarios/linux/dropper-chain.yaml) ·
`T1105/T1059/T1071 ×1` · needs `nc`, `curl`

`curl -o` downloads from a loopback HTTP responder into a fresh `mktemp` file under `/tmp`. One
process executes, connects and writes a file within the window, which is what
`rule_spawn_connect_filewrite` correlates. `curl` is chosen because it does all three under one
pid; `wget ... && ./payload` would be two processes, a different rule. The output file is created
by `mktemp` (`O_EXCL`), so the write cannot follow a planted symlink; the rule keys on the pid,
not the path.

### `download-exec.sh`

[Script](../scenarios/linux/download-exec.sh) · [sidecar](../scenarios/linux/download-exec.yaml) ·
`T1105 ×2`, `T1105/T1059/T1071 ×1`, `T1059/T1071 ×1` · needs `curl`, `python3`, `cmp`

`curl -o` downloads a two-line shell script from a loopback `python3 -m http.server` into a fresh
`mktemp -d` directory, and a second process then runs the script. That is the join
`check_download_then_exec` makes: it remembers each write-intent open by a known downloader and
alerts when an exec's `comm` is the basename of such a path within 60 s. The payload's name has 14
bytes, because the kernel cuts `comm` at 15. `dropper-chain.sh` covers the single-pid chain, not
this join. The count is 2 because the correlator's `rule_connect_filewrite` also writes `T1105`, on
`curl`, and only when the file lands under `/tmp`: the drop directory is always there,
whatever `TMPDIR` says. `curl` also completes the correlator's single-pid chains, which are
asserted too. With the rules checkout loaded, Sigma `susp_tmp_exec` adds `T1059/T1036` on the
payload's exec. The script waits for the listener by reading `/proc/net/tcp` and `tcp6` with
builtins, because a probe that connects would add shell-network alerts of its own. It refuses to
start if the port is already taken, and runs the downloaded file only if `cmp` finds the bytes it
served: content from a listener it did not start is never executed.

### `bind-shell.sh`

[Script](../scenarios/linux/bind-shell.sh) · [sidecar](../scenarios/linux/bind-shell.yaml) ·
`T1571 ×1`, `T1059/T1071 ×1` · needs `nc`

An interactive `sh` wired to a listening `nc` on `127.0.0.1:4445` through a FIFO (portable across
busybox, traditional and OpenBSD `nc`, unlike `nc -e`). `check_listen_port_drift` alerts on a
listener absent from the agent's startup snapshot. It reads the netlink `sock_diag` poll, every 10
seconds ([netlink](https://github.com/synthaea-lab/agent/blob/main/docs/sensors/linux/netlink.md)),
so the script holds the listener for 12 seconds before connecting. Then it sends `id` through the
shell and fails with exit 1 if no `uid=` comes back: a scenario that passes without a working
shell behind the port proves nothing. The client keeps its input open for 2 seconds after the
commands, because Ncat (the `nc` of RHEL, Rocky and Fedora) closes the connection as soon as its input
ends and the answer never arrives. The client `nc`, spawned and then connecting, raises
`T1059/T1071` from `rule_spawn_connect`.

Start the agent before this scenario: a listener present at startup is baseline and never alerts.

### `dns-exfil.sh`

[Script](../scenarios/linux/dns-exfil.sh) · [sidecar](../scenarios/linux/dns-exfil.yaml) ·
`T1048.003/T1071.004 ×1` · needs `python3`, glibc, agent flag `--enable-dns-capture`

Sixteen lookups of 36-character random labels under `tunnel.example.invalid` (never resolves), 0.3
seconds apart, from one Python process calling `socket.getaddrinfo`. The correlator's
`rule_dns_exfil` counts distinct high-entropy subdomains per process. Two constraints dictate the
single Python process:

- The rule aggregates per process, so sixteen `dig` invocations would be sixteen processes with
  one query each, never reaching the threshold.
- On Linux the agent sees DNS through a uprobe on glibc's `getaddrinfo`
  ([uprobes](https://github.com/synthaea-lab/agent/blob/main/docs/sensors/linux/uprobes.md)).
  `dig` and `nslookup` build packets themselves and `getent hosts` uses a different NSS entry
  point, so none of them reach the probe. CPython's `getaddrinfo` calls the libc symbol.

On musl systems the uprobe has nothing to attach to; the rig's catalog notes the scenario as
glibc only.

## Persistence and defense evasion

### `persistence-write.sh`

[Script](../scenarios/linux/persistence-write.sh) · [sidecar](../scenarios/linux/persistence-write.yaml) ·
`T1546.004 ×2`

Appends a marked comment line to `~/.bashrc` and restores the file on exit.
`check_persistence_write` fires on a write-intent open of a path containing a known persistence
location. Two alerts: the append, and the restore, which is also a write-intent open of
`.bashrc`.

The restore copies the backup's content back into the original file instead of replacing it, so
the inode, permissions and a dotfile manager's symlink survive. The backup's name does not
contain `.bashrc`, so it never matches the rule. There is no `touch` before the append: GNU
`touch` opens an existing file for writing, which would be a third alert on GNU systems and not on
busybox ones.

### `profile-d-write.sh`

[Script](../scenarios/linux/profile-d-write.sh) · [sidecar](../scenarios/linux/profile-d-write.yaml) ·
`T1546.004 ×1` · root

Writes one comment line to `/etc/profile.d/synthaea-scenario-<pid>.marker`, then removes it. This
is the system-wide form of the persistence that `persistence-write.sh` exercises for one user's
`~/.bashrc`: a script dropped there runs in every user's login shell. `/etc/profile` sources only
`/etc/profile.d/*.sh`, so the `.marker` name means the file is never run. `check_persistence_write`
matches the directory, not the extension, so the alert is the same as for a real `*.sh` drop.
There is one alert, not two: nothing is restored, and the removal is an unlink, which the rule
does not watch.

### `ptrace-inject.sh`

[Script](../scenarios/linux/ptrace-inject.sh) · [sidecar](../scenarios/linux/ptrace-inject.yaml) ·
`T1055.008 ×1` · root, `python3`

Starts a `sleep` as the target; a Python sibling attaches to it (`PTRACE_ATTACH`), reads one word of
its first writable mapping (`PTRACE_PEEKDATA`), writes the same word back (`PTRACE_POKEDATA`) and
detaches. That is an injector's shape: a write into a process the tracer did not start. A debugger
running its own program is traced through `PTRACE_TRACEME` and never attaches, and `strace` only
reads. `PtraceState::on_ptrace` raises one alert per attachment. The target's memory is unchanged
and the script checks that it is still alive afterwards. Root is needed because Yama
(`ptrace_scope` 1) refuses an attach to a non-descendant.

### `process-vm-write-inject.sh`

[Script](../scenarios/linux/process-vm-write-inject.sh) ·
[sidecar](../scenarios/linux/process-vm-write-inject.yaml) · `T1055 ×1` · root, `python3`

The same injection as [`ptrace-inject.sh`](#ptrace-injectsh) without ptrace: a Python sibling of a
`sleep` reads 8 bytes of the target's first writable mapping with `process_vm_readv(2)` and writes
them back with `process_vm_writev(2)`. One call copies a whole buffer into another process, with no
attach and no stop, so the ptrace rule never sees it. `evaluate_process_vm_write` raises one alert
per write into a process other than the caller; the read alone raises nothing. The target's memory
is unchanged and the script checks that it is still alive afterwards. Root is needed because the
kernel applies the ptrace access check, and Yama with it, to both calls.

### `proc-mem-inject.sh`

[Script](../scenarios/linux/proc-mem-inject.sh) · [sidecar](../scenarios/linux/proc-mem-inject.yaml) ·
`T1055.009 ×1` · root, `python3`

The third injection path, through the target's memory file. A Python sibling of a `sleep` opens
`/proc/<sleep>/mem` read-write and reads 8 bytes of the target's first writable mapping at their
address. It then writes the same bytes back at the same offset. No ptrace request and no
`process_vm_writev` are made, and the kernel would let the write through even to a read-only text
page. The sensor's path filter drops only reads under `/proc`, so the write-intent open is
reported. `ProcMemState::on_file_open` raises one alert when the writer is neither the target nor
the target's parent: gdb writes its breakpoints into the program it runs through this file, and
stays silent. The target's memory is unchanged and the script checks that it is still alive
afterwards. Root is needed because Yama refuses the write open for a non-descendant.

### `log-clear.sh`

[Script](../scenarios/linux/log-clear.sh) · [sidecar](../scenarios/linux/log-clear.yaml) · `T1070.002 ×1` ·
root

Creates `/var/log/synthaea-scenario-test.log` and deletes it. `check_log_file_delete` fires on a
delete under a known log location. The safety-net cleanup checks that the file exists before
removing it: the probe fires at syscall entry, before the kernel knows whether the file exists, so
a second `unlink` would be a second alert. The exec-side sibling is
[`journald-vacuum.sh`](#journald-vacuumsh).

### `journald-vacuum.sh`

[Script](../scenarios/linux/journald-vacuum.sh) · [sidecar](../scenarios/linux/journald-vacuum.yaml) ·
`T1070.002 ×1` · needs `journalctl` (a systemd distro)

Runs `journalctl -D <dir> --vacuum-time=1s` against a journal directory it creates. On the system
journal, the same command drops every archived file at once. `check_log_clear_exec` fires on an
exec whose command line holds `journalctl` and `--vacuum`, so pointing `-D` at a throwaway
directory gives the same alert without vacuuming the real journal. With `log-clear.sh`, it gives
T1070.002 a second scenario, through a second rule.

### `systemd-unit-start.sh`

[Script](../scenarios/linux/systemd-unit-start.sh) · [sidecar](../scenarios/linux/systemd-unit-start.yaml) ·
`T1543.002 ×2` · needs root and `systemctl`

Writes a oneshot unit that runs `/bin/true` under `/etc/systemd/system/`, starts it, and removes
it on exit; the unit has a random name and is never enabled. Two alerts: `check_persistence_write`
for the unit file, and `check_systemd_service_persistence` for the start, which the journal sensor
reports only for a unit new on the host (its files changed within a day, or no file defines it).

The scenario then starts `systemd-tmpfiles-clean.service`, which the distribution installed long
ago and a timer runs daily. That start must raise nothing, and the sidecar's exact count checks
it: before 2026-11-28 every unit alerted the first time the agent saw it start.

### `kernel-module-load.sh`

[Script](../scenarios/linux/kernel-module-load.sh) · [sidecar](../scenarios/linux/kernel-module-load.yaml) ·
`T1547.006 ×1` · root, `insmod` (kmod)

Copies the distribution's own `dummy` module into a fresh directory under `/tmp`, loads that copy
with `insmod` (`finit_module(2)`), then unloads it with `rmmod`. A rootkit loads the `.ko` it
dropped the same way, from a writable directory, where `modprobe` only loads from the module tree.
`evaluate_kernel_module` fires on a `finit_module` load whose file, read by the sensor from
`/proc/<pid>/fd`, lies outside `/lib/modules/` and `/usr/lib/modules/`. The module is loaded with
`numdummies=0`, so no network interface appears. The script refuses to run (exit 2) when `dummy`
is already loaded, so it never unloads a module the host uses.

RHEL, Fedora and Arch ship compressed modules (`dummy.ko.xz`, `.ko.zst`). `insmod` decompresses
such a file itself and passes the image from memory (`init_module(2)`): the load has no file
descriptor, so the agent has no path to judge and raises nothing. The script therefore decompresses
the staged copy first (`xz`, `zstd` or `gzip`), which is also what a dropped rootkit looks like.
A module loaded from a memory image is a separate gap of the rule, not covered here.

It waits 12 s before loading: the sensor reads `/proc/<pid>/fd` after the fact and `insmod` exits
within a millisecond, and right after the agent starts the drain is late (Rocky 9.7, kernel 5.14:
0 alerts in 10 runs started at once, 10 in 10 after 12 s). A host that drains slower than that
loses the path and raises nothing.

### `timestomp-linux.sh`

[Script](../scenarios/linux/timestomp-linux.sh) · [sidecar](../scenarios/linux/timestomp-linux.yaml) ·
`T1070.006 ×3` · needs `python3`, the BPF LSM active and kernel 5.14 or later

Sets file times explicitly three ways (`touch -d`, Python `os.utime`, `touch -m -d`), then makes
three changes that must stay silent: a write (the kernel sets the mtime), a plain `touch`
(`UTIME_NOW`) and a `chmod`. The agent's BPF-LSM `inode_setattr` hook
([lsm](https://github.com/synthaea-lab/agent/blob/main/docs/sensors/linux/lsm.md)) reports explicit
time sets, and `evaluate_file_set_time` turns them into alerts. `tolerance: 0` makes the three
silent operations part of the assertion. The hook has the `(idmap, dentry, attr)` signature from kernel 6.3 and
`(dentry, attr)` before; an agent that has agent#443 attaches the program that matches the kernel's BTF, and
the scenario was run with it on kernel 5.14 (Rocky 9.7) and 6.1 (Debian 12), three alerts each. An agent
without it disables the hook below 6.3 and the scenario raises nothing. The rig skips kernels below 5.14.

### `signal.sh`

[Script](../scenarios/linux/signal.sh) · [sidecar](../scenarios/linux/signal.yaml) · `T1562.001 ×2` · root

Tests the signal probe's kernel-side filter and the tamper rule on top of it
([signals](https://github.com/synthaea-lab/agent/blob/main/docs/sensors/linux/signals.md)). The
default `live` mode, which the sidecar covers:

1. 62 signals between two unrelated `sleep` processes must produce zero signal events.
2. `kill -0` to the agent must produce one signal event and no alert.
3. `SIGTERM` and `SIGKILL` to the agent from `nobody` (both fail with `EPERM`; the agent survives)
   must produce two events and two `T1562.001` alerts from `check_security_process_signal`. The
   probe fires at syscall entry, before the permission check, which is what makes a failed attempt
   visible.

The script counts events and alerts in the agent's own files before and after each step and
prints `PASS` or `FAIL` per check, because "zero events from unrelated traffic" is not an alert
count. `kill` mode then really kills the agent and records the sender pid in a state file in the
caller's private runtime directory (`$XDG_RUNTIME_DIR`, `/run/user/<uid>` or, for root, `/run`;
never `/tmp`, where a planted symlink could redirect a root write). After the agent restarts,
`verify-kill` waits up to 30 seconds for the replayed `T1562.001` alert naming that sender. The
replay depends on bpffs at `/sys/fs/bpf`. The rig runs only `live`, since the other two modes
restart the agent.

## Ransomware and response

### `ransomware-rename-burst.sh`

[Script](../scenarios/linux/ransomware-rename-burst.sh) · [sidecar](../scenarios/linux/ransomware-rename-burst.yaml) ·
`T1486 ×1` · needs `python3`

Renames 22 empty files from `file<n>.docx` to `file<n>.docx.locked` in a fresh directory under
`$HOME`. `check_mass_rename_pattern` fires at 20 renames in 5 seconds where the old name is a
strict prefix of the new one, whatever the extension. 22 gives a margin over the threshold.

- `single` (default, covered by the sidecar): one Python process does every rename; the per-pid
  counter fires.
- `loop`: one `mv` per file. Each `mv` is a new pid, so only the per-parent counter can see the
  burst.

The directory is under `$HOME` because ransomware targets documents, and to stay independent of
the sensor's special handling of `/tmp`.

### `ransomware-reflex.sh`

[Script](../scenarios/linux/ransomware-reflex.sh) · [sidecar](../scenarios/linux/ransomware-reflex.yaml) ·
`T1083 ×1(+2)`, `T1486 ×1(+3)`, `RESPONSE-KILL ×1(+2)` · `python3`; `[deception] canary_dirs`
and `CANARY_DIR`; `EXPECT`; opt-in in the rig

The ransomware reflex
([`ransomware_join.rs`](https://github.com/synthaea-lab/agent/blob/main/crates/rules/src/ransomware_join.rs))
kills a process that both raised the rename burst and touched a planted canary file
([deception](https://github.com/synthaea-lab/agent/blob/main/docs/detection/deception.md)) within
60 seconds. The scenario finds a canary the agent armed in `CANARY_DIR`: the first entry of the
agent's inventory (`<state_dir>/deception/inventory.json`) that sits in that directory and starts
with `# SYNTHAEA DECOY`. When the inventory cannot be read it takes the first file with that header,
which can be a leftover of an earlier planting: the agent does not watch it, so no T1083 and no
`RESPONSE-KILL` follow (seen on Rocky 9.7, 2026-12-10). It then creates 300 throwaway `doc_<n>.docx` files beside them, then starts one Python
"encryptor" that reads one canary and renames the files one by one, 0.04 seconds apart.

It checks its own side: with `EXPECT=enforce` (agent started with `--enable-kill`) the encryptor
must exit 137 (`SIGKILL`) with at most `MAX_ENCRYPTED` (60) files renamed; with `EXPECT=observe`
it must finish all 300. The earliest the reflex can act is the 20th rename, and 60 leaves room for
sensor and drain latency at 25 renames per second.

`CANARY_DIR` must not be under `/tmp`, `/var/tmp` or `/dev/shm`, where the sensor does not report
read-only opens: the canary read would never be seen. The script stops with exit 2 when it is,
or when no canary is present. The encryptor is a single process because the join is per process.

The script opens one canary in its precondition check and the encryptor opens the same one: each
open of a canary by a process is a `T1083`, and the sidecar allows three (`×1(+2)`). The agent
plants four canaries, so reading all of them in both places raised eight on Rocky 9.7 and the rig
judged the run FAIL on the count.

### `response.sh`

[Script](../scenarios/linux/response.sh) · [sidecar](../scenarios/linux/response.yaml) ·
`BAYES ×1(+2)`, `RESPONSE-KILL ×1(+5)`, `RESPONSE-QUARANTINE ×1(+5)`, and one each of `YARA`,
`T1059/T1036`, `T1059.004/T1071`, `T1059/T1071`, `T1071/T1041`, `T1571` · `nc`;
[`response-marker.yar`](../scenarios/linux/response-marker.yar) in the content; `EXPECT`

Writes `/tmp/synthaea-response-payload.bin` containing the marker string
`SYNTHAEA-RESPONSE-SCENARIO-MARKER`, which the bundled YARA rule matches, then drops a copy of the shell in `/tmp` and runs it as one
process that connects to a loopback listener every second, 30 times. The correlator's Bayesian
belief crosses its threshold (`BAYES`) and the agent's
[response](https://github.com/synthaea-lab/agent/blob/main/docs/response.md) kills the process
and quarantines the payload, or, without `--enable-kill --enable-quarantine`, records that it
would have.

The implant is one long-lived process on purpose: a kill lands on the pid whose event crossed
the threshold. It runs from `/tmp` on purpose too: the correlator counts each piece of evidence
once, and a system binary that beacons stays under the threshold, as it must. `beacon.sh`'s
`nc` clients, run from `/usr/bin`, raise their alerts and no `BAYES`. The
self-check mirrors `ransomware-reflex.sh`: killed (exit 137) and payload gone for
`EXPECT=enforce`, ran to completion and payload present for `EXPECT=observe`. The rig runs it in
`observe` mode with the YARA file added to the run's content.

The `RESPONSE-*` techniques fire in both modes; only the message ("killed pid N" against
"... (observe-only)") differs. The sidecar cannot tell the modes apart, the self-check can.
After an enforce run, the agent's `quarantine` command lists and restores the payload.

## Log sources

These scenarios need a real service writing a log file and a `[[logs.sources]]` entry in
`agent.toml` pointing at it ([service logs](https://github.com/synthaea-lab/agent/blob/main/docs/sensors/linux/service-logs.md)).
Each script's header gives the configuration. They are opt-in in the rig, which does not set up
the services.

### `mysql-failed-login.sh`

[Script](../scenarios/linux/mysql-failed-login.sh) · [sidecar](../scenarios/linux/mysql-failed-login.yaml) ·
`T1110 ×1`, `T1071/T1041 ×1`

Six failed logins to `127.0.0.1:3306` as a made-up user (`edr_lab_victim` by default). The agent
turns each `Access denied` line of the MariaDB or MySQL error log (a `mysql_error` source) into a
failed authentication, and the brute-force rule (`on_auth`, five failures in 60 seconds per user
and source) fires once. The error log must be a file: Debian and Ubuntu MariaDB log to the journal
by default, and MySQL 8 needs `log_error_verbosity = 3` to log the denials.

The six `mariadb` clients reach port 3306 within a minute, which `check_beacon` reports as a
`T1071/T1041` beacon (`×1`); it is listed in the sidecar so the verdict is PASS. Agents before
agent#449 also raised the bare `T1059/T1071` spawn + network alert for each client.

### `web-webshell.sh`

[Script](../scenarios/linux/web-webshell.sh) · [sidecar](../scenarios/linux/web-webshell.yaml) ·
`T1505.003 ×1`, `T1059 ×1`, `T1059/T1036 ×1` · nginx or Apache on port 80, `curl`; an
`access_combined` source

Sends one request per access-log signature (SQL injection, path traversal, scanner user agent)
plus an ordinary one, waits three seconds, spawns a shell from a fake web server (`/tmp/nginx`,
as in `lineage.sh`), then sends a web-shell-like request (`/uploads/c99.php?cmd=id`). The
correlator's `rule_web_request_shell` pairs a shell spawned by a web server with a signature
request read from the shell's time through three seconds after it, which is why the decisive
request comes after the shell: the access log line is written after the response. The earlier
requests are read first and do not pair. The fake parent raises `T1059` through
`check_web_server_spawns_shell`.

Besides those, the sidecar lists `T1059/T1036 ×1`, which the script causes on the way: the
stand-in server runs from `/tmp`. Agents before agent#449 also raised the bare `T1059/T1071`
spawn + network alert for each `curl`.

### `web-webshell-php.sh`

[Script](../scenarios/linux/web-webshell-php.sh) · [sidecar](../scenarios/linux/web-webshell-php.yaml) ·
`T1505.003 ×1`, `T1059 ×1`, `YARA ×1`, `RESPONSE-QUARANTINE ×1` · root, Apache with PHP-FPM on
port 80, `curl`; an `access_combined` source

The real version of the previous scenario: it drops a one-line PHP web shell under
`$WEB_ROOT/uploads/` (default `/var/www/html`) and requests it with `cmd=id`, so a real `php-fpm`
worker spawns the shell. It exits 1 if the server does not execute PHP.

The sidecar also lists a `YARA` match on the dropped file and a `RESPONSE-QUARANTINE` (observe
mode, so it only records what it would have moved): the file is a real web shell.

### `web-custom-logformat.sh`

[Script](../scenarios/linux/web-custom-logformat.sh) · [sidecar](../scenarios/linux/web-custom-logformat.yaml) ·
`LOG-SOURCE ×1`, `T1071/T1041 ×1` · an Apache vhost on port 8081 with a custom `LogFormat`, declared as
`access_combined`

Sends 21 requests to a vhost whose log is not in combined format and waits 65 seconds. The agent
reports a source whose lines mostly fail to parse (at least 10 lines in 60 seconds, at least half
rejected) once, as `LOG-SOURCE`, instead of staying silently blind. The extra request after the
wait makes sure a poll runs after the window closes.

The 21 `curl` processes each connect to the same port within a minute, which `check_beacon`
reports as a `T1071/T1041` beacon (`×1`, listed in the sidecar). Agents before agent#449 also
raised `T1059/T1071` about forty times.

## Fleet

### `prevalence-lineage.sh`

[Script](../scenarios/linux/prevalence-lineage.sh) · [sidecar](../scenarios/linux/prevalence-lineage.yaml) ·
`T1059 ×3`, `T1059/T1036 ×3`, `T1505.003 ×3` · `TAG`; agents enrolled with a [control plane](https://github.com/synthaea-lab/server)

The `lineage.sh` chain, from `/tmp/prevalence-<TAG>/nginx`. The agent alerts locally as in
`lineage.sh`; the point is on the server, which records the transition
`/tmp/prevalence-<TAG>/nginx -> <shell>` as a prevalence key. Running the same `TAG` on two hosts
must show "seen on 2 hosts" on the case's transition line, and a `TAG` run on one host "seen on 1
host". The sidecar asserts only the local alerts (the same three as `lineage.sh`, since the stand-in
`nginx` is the same copy of a shell in `/tmp`); the fleet half is read on the server.

## Other stimuli

| File | What it checks | How to run |
| --- | --- | --- |
| [`pending-syscall-exit-exec.c`](../scenarios/linux/pending-syscall-exit-exec.c) | A negative case for the syscall-exit probes: a thread calls `execve` while the leader is blocked in `accept(2)`. The captured events must show an `ExecEvent` for `/bin/true` under the printed pid and no `SocketAccept` for it | `gcc -O2 -Wall -Wextra -pthread scenarios/linux/pending-syscall-exit-exec.c -o pending-syscall-exit-exec`, then run it as root with the agent capturing events |
| [`v652-beacon.rs`](../scenarios/linux/v652-beacon.rs) | The kill gate's exemption for service binaries: a dependency-free binary that tries a TCP connection to `127.0.0.1:4444` every second, 90 times. Installed under a trusted path (`/usr/libexec/v652-beacon`) and run as a systemd unit's `ExecStart`, its main process has parent pid 1, the case the [kill gate](https://github.com/synthaea-lab/agent/blob/main/docs/response.md#the-kill-gate) protects, unlike a shell or interpreter | `rustc -O scenarios/linux/v652-beacon.rs`, then install it and a unit on the test machine |

Neither has a sidecar or a rig catalog row; both are judged by reading the agent's output.
