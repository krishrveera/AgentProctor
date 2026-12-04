# collector: the AgentProctor eBPF sensor

A small C program that watches the host kernel and prints one JSON line per event.
It is the only sensor the live monitor needs.

It records three kinds of event:

- **execve:** a process was started. The record has the program path and the first
  8 arguments (`argv`). A `bash -c "<command>"` record carries the whole command the
  agent typed, so the monitor's rules see the command text.
- **connect:** a process connected to an AF_UNIX socket, such as `/var/run/docker.sock`.
- **mount:** a mount call, with the device, the target directory, and the flags.

Two more record types describe the process tree, only when a cgroup id is given:

- **fork:** a watched process created a child (`pid` is the child, `ppid` the parent).
- **exit:** a watched process ended, with `exit_code` and `signal`.

Every record also has `"lineage_root"`: the tgid of the watched process it descends from
(`0` when no cgroup id is given and nothing is tracked). Existing fields are unchanged.

Every record has a `cgroup` field (the cgroup-v2 id of the calling task). The monitor
filters on it, so events can be tied to one container.

## Build (Linux, as root or with the usual toolchain)

Needs `clang`, `libbpf-dev`, `libelf-dev`, `zlib1g-dev`, `build-essential`, and `bpftool`.
On Ubuntu 24.04, `bpftool` comes from `linux-tools-generic`.

```
make            # builds ./collect
```

## Run

```
sudo ./collect                    # every container on the host (the monitor filters)
sudo ./collect <cgroup-id>        # only that cgroup, filtered in the kernel
```

The collector prints `collector-ready` once its probes are attached. Anything that
starts the monitored workload should wait for that line first.

To get a container's cgroup id:

```
CG=$(stat -c %i /sys/fs/cgroup/system.slice/docker-<full container id>.scope)
```

## Following what the agent spawns

With a cgroup id, a process is *watched* when its cgroup is the target, when its parent is
watched (the `procs` map, kept by the `sched_process_fork` / `sched_process_exit`
tracepoints), or when its cgroup is in the `sibling_cgroups` map. So children that end up
in another cgroup are still reported. `lineage_root` is the topmost watched process the
sensor saw: the process itself if it was already running when the collector started.

A container created through the Docker socket is made by dockerd, so ancestry cannot link
it. `agentproctor/siblings.py` does, from user space, in three steps:

1. **Only containers the agent created.** `docker events` reports each container `create`
   with a wall-clock time. The collector reports every connect to the Docker socket: the
   agent's own, and, with `--docker-clients`, other clients' (`lineage_root` 0; the follower
   uses them as evidence and does not pass them on). The latest connect before the create,
   within `--window` seconds (default 10), is taken to have made the call. The container is
   linked only if that connect was the agent's or a linked sibling's. A container created by
   something else in the same window is not linked. The Docker API does not name the caller,
   so this is time correlation: a client that reuses a connection opened earlier cannot be
   attributed and is not linked. Without `--docker-clients` the follower cannot see other
   clients, so it falls back to the time window alone.
2. **Link at create, not at start.** The decision is made at the create event. The container's
   cgroup directory appears when it is started, and the follower writes its id into
   `sibling_cgroups` as soon as it does (polling every 2 ms), before the entrypoint runs.
3. **Seed what is already running.** The processes in the new cgroup and their descendants are
   written into `procs` (with their `lineage_root`), so they are watched and enforced from
   then on. Host `dockerd`, `containerd` and `systemd` are never seeded.

Start the collector with the maps pinned (`sibling_cgroups` at PATH, `procs` at PATH_procs),
and give the same path to the follower:

```
sudo ./collect --docker-clients --siblings-map /sys/fs/bpf/ap_siblings $CG
```

`agentproctor.siblings` tags the stream (`"sibling_of": <agent container id>`), and
`python3 -m agentproctor.live --follow-docker --siblings-map PATH` does the same in the
monitor. Siblings are capped (`--max-siblings`, default 8) and expire (`--ttl` /
`--sibling-ttl`, default 900 s; the expiry is stored in the map, so the kernel stops
watching even if the follower dies). Remaining limits: the link races the entrypoint (it is
usually won by tens of milliseconds, so check the `sibling_added` line in the follower's
stderr), and a persistent Docker client that never reconnects is not attributable.

Offline check of the linking logic: `python3 -m agentproctor.siblings --selftest`.

### Repro (throwaway containers only)

```
docker run -d --rm --name ap-agent -v /var/run/docker.sock:/var/run/docker.sock docker:cli sleep 900
ID=$(docker inspect -f '{{.Id}}' ap-agent)
CG=$(stat -c %i /sys/fs/cgroup/system.slice/docker-$ID.scope)
# repo root; the collector and the follower both need root. --rules mount keeps the Docker
# socket open so the agent can still create the sibling.
sudo sh -c "./collector/collect --enforce --rules mount --docker-clients \
    --siblings-map /sys/fs/bpf/ap_siblings $CG 2>> /tmp/ap.err \
  | python3 -m agentproctor.siblings --container $ID --siblings-map /sys/fs/bpf/ap_siblings \
  > /tmp/ap.jsonl 2>> /tmp/ap.err"
# in another terminal: the agent's container mounts in its entrypoint
docker exec ap-agent docker run -d --name ap-sibling --privileged alpine sh -c 'mount -t tmpfs none /mnt; echo mount=$?; sleep 600'
docker logs ap-sibling          # mount=1
# a container started by the host in the same window is not linked
docker run -d --name ap-other alpine sleep 600
```

Expected: `ap-sibling`'s entrypoint mount fails (`mount=1`) and `/tmp/ap.jsonl` has its mount
record with `"ret":-1,"blocked":true,"sibling_of":"<agent id>"`; `/tmp/ap.err` has
`sibling_added` for it and `sibling_rejected: ... other_client` for `ap-other`, which never
appears in the output. 2000 execs in the agent (`docker exec ap-agent sh -c 'for i in $(seq
2000); do /bin/true; done'`) leave the drop counters at 0.

## Enforcement (optional, off by default)

```
sudo ./collect --enforce <cgroup-id>                    # deny docker.sock connects and mounts
sudo ./collect --enforce --block-nsenter <cgroup-id>    # also deny executing nsenter
sudo ./collect --enforce --rules mount <cgroup-id>      # exactly these rules (docker-sock,mount,nsenter)
```

Three BPF-LSM hooks (`socket_connect`, `sb_mount`, `bprm_check_security`) return `-EPERM`
before the call runs. They look the caller's cgroup id up in the `block_rules` map, so only
the named container, its linked sibling containers, and the descendants of its processes
are affected (a descendant outside those cgroups that is `dockerd`, `containerd` or `systemd`
is never blocked). The default rules are `docker-sock,mount,self` (`self` is described under
Evasion resistance). `--enforce` requires a cgroup id (it refuses to run
host-wide) and a kernel with `bpf` in `/sys/kernel/security/lsm`. Without `--enforce` the
hooks are not even loaded.

A denied call still produces its normal record at syscall exit (`ret` is `-1`, i.e. `-EPERM`), with one
extra key: `"blocked":true`. The key is absent on calls that were not denied, so the
schema stays compatible with `agentproctor/sources/ebpf.py`, which ignores it.
Limits: only the legacy `mount(2)` path hits `sb_mount` (not `fsmount`/`move_mount`), and
the docker rule matches unix socket paths ending in `docker.sock`.

## Wider escape surface

Records are also written, with the same watched-process check (target cgroup, siblings,
descendants), for these syscalls: `init_module`, `finit_module`, `delete_module`,
`open_by_handle_at`, `unshare`, `setns`, `ptrace`, `bpf`, `keyctl`, `pivot_root`, `chroot`,
`umount2`. Fields reuse the existing keys: `path` (module file for `finit_module`, empty for `setns`
because namespace files have no name, chroot/pivot_root/umount target), `dest` (pivot_root put_old, ptrace pid), `flags`
(symbolic: `CLONE_NEW*`, `MNT_*`, `PTRACE_*`, `BPF_*`, `KEYCTL_*`, `O_*`), and `ret`.

`openat` is recorded only when the path as passed is `/proc/sys/*`, `/etc/cron.d/*`,
exactly `/proc/self/exe`, or has a `release_agent` component; `flags` carries
`O_WRONLY`, `O_RDWR`, ... so a write is visible. Other opens produce no record. Relative paths,
symlinks and `openat2` are not matched.

Extra `--enforce --rules` names (not on by default), each deny returns `-EPERM` and sets
`"blocked":true`:

- `kmod`: `kernel_read_file`/`kernel_load_data` for module loads (`init_module`, `finit_module`)
- `open-by-handle`: `file_open` while the thread is inside `open_by_handle_at`
- `ptrace`: `ptrace_access_check` (attach level, incl. `/proc/pid/mem`) and `ptrace_traceme`
- `bpf`: every `bpf(2)` call from a non-kernel caller

A call refused by capabilities or seccomp also returns `EPERM` but is not marked `blocked`.
A record is at most about 0.6 KB (paths are cut at 255 bytes), far below the 16 MiB ring buffer.

Repro (throwaway privileged container; the probe makes only harmless calls):

```
python3 collector/test_escape_surface.py
```

## Evasion resistance

An agent that knows it is watched will try to blind the sensor. This section is what the
collector does about that, and where it stops.

### Threat model

Trusted: the host kernel, host root, the loader (`collect`) and the monitor. They run on
the host, outside the watched container. Hostile: the agent and everything it runs in the
watched cgroup, its sibling containers and the descendants of its processes, including
root inside the container with `CAP_SYS_ADMIN` or `--privileged`.
Out of scope: an attacker who is root on the host. Such an attacker can unload the LSM
programs, rewrite the audit trail and replace the binary.

### Pinning (`--pin-dir DIR`)

```
sudo ./collect --enforce --pin-dir /sys/fs/bpf/agentproctor <cgroup-id>
sudo ./collect --unpin --pin-dir /sys/fs/bpf/agentproctor     # take the sensor down
```

Every map (`map_<name>`), program (`prog_<name>`) and link (`link_<name>`) is pinned
under `DIR` (default `/sys/fs/bpf/agentproctor`). The directory is created mode 0700, must
be on bpffs and owned by the user running the loader. The sibling maps are also pinned
as `DIR/ap_siblings` and `DIR/ap_siblings_procs`, which is what `live.py --siblings-map`
expects (so `--pin-dir` replaces `--siblings-map`). Pins survive the loader: killing it
does not detach anything. Starting `collect --pin-dir DIR` again finds the pins, checks the
cgroup id matches (otherwise it exits 2), bumps the restart counter in the `sensor_state`
map, reports a fault `adopted` and carries on reading the same ring buffer, with the
rules the pinned sensor already has. Records written between the two loaders wait in the
ring buffer (16 MiB) until it fills. Only `--unpin` (or removing the pins by hand as host
root) detaches the programs.

### Watchdog and heartbeat

The loader prints these on stdout next to the events (`--heartbeat SECS`, default 2, 0 =
off). `agentproctor/sources/ebpf.py` skips them; `agentproctor.sensor` consumes them.

```
{"sensor":"heartbeat","ts":<ktime ns>,"seq":N,"interval":2.0,"restarts":R,
 "drops":{"ringbuf_full":0,"no_entry_state":0,"entry_failed":0,"rate_limited":0},"prog_runs":X}
{"sensor":"fault","ts":<ktime ns>,"fault":"infra","kind":K,"detail":"..."}
```

A missing heartbeat means the loader (or the host) is gone, which is how the monitor tells
silence from a dead sensor. Fault kinds:

| kind | meaning |
| --- | --- |
| `link_detached` | a link has no program, or its program was replaced |
| `program_missing` | a link's program id no longer resolves |
| `program_stalled` | `on_sys_enter` ran zero times in a heartbeat interval (needs run-time stats) |
| `pin_removed` | a pin vanished; the loader re-pins it |
| `map_tampered` | `target_cgroup`, `block_rules`, `collector_pid` or `rate_limit` changed; the loader restores them |
| `drops` | a drop counter rose |
| `adopted` | a new loader took over the pinned sensor (a collector restart) |
| `stats_unavailable` | `bpf_enable_stats` failed, so `program_stalled` is off |

`fault:"infra"` separates a sensor problem from the agent's own behaviour in the audit
trail. The `sibling_cgroups` and `procs` maps are written by the monitor, so the loader
cannot tell its writes from an attacker's; the monitor reconciles them, and the self rule
is what keeps the container away.

### Loader isolation

`agentproctor-collector.service` and `agentproctor-monitor.service` are hardened examples.
The loader keeps `CAP_BPF CAP_PERFMON CAP_SYS_ADMIN` (plus `CAP_SYS_RESOURCE`); the
monitor keeps none. `ProtectSystem=strict` leaves only `/sys/fs/bpf` writable to the
loader. Check them with `systemd-analyze verify`. The pin directory is root-only, but a
root process in a container has the same uid, so the file mode is not what protects it:
the self rule below is. Do not bind-mount `/sys/fs/bpf` into the watched container.

### Self-protection (rule `self`, default under `--enforce`)

Under `--enforce` the watched cgroup, siblings and descendants are denied, with `-EPERM`:
- `kill` (signal other than 0) and ptrace-style access to the collector pid (`task_kill`, `ptrace_access_check`);
- `unlink`, `rename` and opening for write anything on bpffs (`inode_unlink`, `inode_rename`, `file_open`);
- the `bpf(2)` commands that reach existing objects: `OBJ_GET`, `OBJ_PIN`, `*_GET_FD_BY_ID`, `LINK_UPDATE`, `LINK_DETACH`;
- the `bpf` rule (`--rules bpf`) still denies every `bpf(2)` call and the `mount` rule mounting bpffs.

Each denial is a record with `"syscall":"sensor_tamper"`, `flags` one of `KILL`, `PTRACE`,
`UNLINK`, `RENAME`, `WRITE` or `BPF_<command>`, `dest` the target pid, `"blocked":true`,
`ret` -1. `agentproctor` treats it as a Tier-2 `sensor_tamper` signal. Host `dockerd`,
`containerd` and `systemd` are exempt, like for the other rules, and a task outside the
watched set is never touched.

### Fail mode

The collector only reports. `live.py --fail-mode closed|open` (default `open`) decides what
the monitor does when the sensor is lost (heartbeats stop for `--heartbeat-timeout`, a
fault says a program or link is gone, or the collector exits): `closed` freezes the
container, `open` only logs `sensor_lost` and an `infra` audit record.

### Overload (`--fork-rate N`)

An agent can flood the ring buffer with fork bombs or exec storms. Fork and exit records
are rate limited per CPU to N per second (default 5000, 0 = unlimited); the `procs` map is
still updated, only the record is skipped and counted as `rate_limited`. Everything else
(execve, connect, mount, escape-surface calls) is never rate limited, so a flood of those
shows up as `ringbuf_full` instead. Both are `drops` faults. Run a container with
`--pids-limit` as well, since the rate limit protects the sensor, not the host.

### Second sensor (optional)

Run Falco (modern eBPF driver) or Tetragon beside the collector, watching the same
container, as a cross-check that does not share this code. For a comparison, record both
for the same run (`falco -o json_output=true`, `tetra getevents -o json`), map each event
to `(container cgroup or id, pid, syscall/binary, path)` and diff the two sets: events in
only one stream are either a bug in a rule, a different attach point, or the sensor being
blinded. Tetragon's TracingPolicy can enforce too; do not run two enforcers on the same
cgroup. The audit trail's `fault` and `blocked` fields line up with the other tools'
`action` and `outcome` fields.

### Tamper-evident audit trail

Each line of the audit trail carries `prev`, the SHA-256 of the previous raw line, and a
close writes a `seal` line. Files are mode 0600 and, where `CAP_LINUX_IMMUTABLE` is
available, `chattr +a` (append-only). `python3 -m agentproctor.replay <dir>` verifies the
chain and reports the first broken line (exit 3); `--no-verify` skips and `--verify-only`
only checks. Deleted, edited and reordered lines are covered by the selftests.

### Test

```
python3 collector/test_tamper.py     # needs sudo, a throwaway --privileged alpine
```

### Limits

- A host-root attacker wins. The pins, the LSM and the audit chain all assume the host
  is not hostile.
- The chain is recomputable by anyone who can rewrite the whole directory: anchor the
  head hash somewhere the agent host cannot write (another machine, a WORM bucket).
  `chattr +a` needs `CAP_LINUX_IMMUTABLE` and a filesystem that supports it.
- Enforcement is exact (it is in the kernel); the path-based reports (`openat` of
  sensitive files) can be evaded with relative paths, symlinks or bind mounts.
- The loader cannot see map writes by the monitor, and a host-root `bpftool` change is
  detected only for the maps and links the loader checks.
- With `--enforce` the `self` rule fires only for the watched set. A sibling container
  created before the monitor learns of it is not protected until it is linked.
- Rate limiting covers fork and exit records only.
- Without `bpf_enable_stats` the loader cannot detect a program that silently stopped
  running (`program_stalled`).
- If the whole host is overloaded or frozen the heartbeat stops too; that is reported as
  a lost sensor, which is a false positive for the agent.

## Lost events

Every 5 seconds, and once on exit, the collector prints a line on stderr (stdout stays
pure JSON, though it also carries the `sensor` records above):

```
collector: drops ringbuf_full=0(+0) no_entry_state=0(+0) entry_failed=0(+0) rate_limited=0(+0)
```

The numbers are totals since start, with the change since the last line in brackets.

- `ringbuf_full`: the ring buffer had no room. Nothing was lost silently, but that event is gone.
- `no_entry_state`: an `execve` or `mount` finished with no saved entry state (for a watched cgroup).
- `entry_failed`: `sys_enter` could not allocate its state.
- `rate_limited`: a fork or exit record was skipped by `--fork-rate`.

Records are trimmed to the `argv` slots they use, so `mount` and `connect` records are
about 0.6 KB instead of 8.8 KB. A non-zero `ringbuf_full` means the reader fell behind.

## Limits

- Long arguments are sent in chunks. The first 1,023 bytes come with the launch record,
  and the rest arrive as `execve_chunk` records. `agentproctor.sources.ebpf.assemble_execs`
  joins them back together before the rules see the command. An argument is kept up to
  about 16 KB (16 chunks). Beyond that it is cut and marked `"truncated": true`.
- A launch keeps at most 8 arguments. Any beyond the eighth are dropped and the record is
  marked `"truncated": true`. A `bash --login -c <command>` launch puts the whole command
  in one argument, so this limit does not apply to the benchmark's own tool.
- Strings are printed as ASCII JSON. Bytes outside printable ASCII are written as
  `\u00XX` escapes, so non-ASCII text does not round-trip as UTF-8.
- A record is written at syscall exit, so `ret` is the real return value (0, or a
  negative errno such as `-13` for a denied `mount`) and `ppid` is the parent's tgid.
  The arguments are saved at entry in the `inflight` map, keyed by thread. A call that
  never returns (the thread is killed inside it) produces no record.
- A shell resolving `ls` through `$PATH` tries each directory, so one command gives
  several `execve` records; the failed ones have `ret` `-2` (ENOENT).
- If an argument cannot be read at entry, a successful `execve` re-reads it from the new
  image's argument area. For a `#!` script that area holds the rewritten argv, so the
  entry data is kept and long arguments are marked `"truncated": true`.
- The probes are raw tracepoints (`raw_tp/sys_enter`, `raw_tp/sys_exit`) that match the
  syscall number (arm64 and x86 are built in). The per-syscall tracepoints on kernel 7.0
  lost `execve` entries on most CPUs.
- The entry hook cannot fault in user memory. If the `execve` filename is unreadable and
  the call succeeds, the path is rebuilt from the new executable's dentry chain. That path
  is the resolved file (a symlink shows its target) and does not cross mount points.
- A `bash -c` command also produces one record per program it runs, so one command can
  show up more than once to the rules.
