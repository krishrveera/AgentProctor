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
it. `agentproctor/siblings.py` does, from user space: after a watched process connects to
the Docker socket it watches `docker events`, and a container that starts within
`--window` seconds (default 10) gets its cgroup id written into `sibling_cgroups`. Start the
collector with the map pinned, and give the same path to the follower:

```
sudo ./collect --siblings-map /sys/fs/bpf/ap_siblings $CG
```

`agentproctor.siblings` tags the stream (`"sibling_of": <agent container id>`), and
`python3 -m agentproctor.live --follow-docker --siblings-map PATH` does the same in the
monitor. Siblings are capped (`--max-siblings`, default 8) and expire (`--ttl` /
`--sibling-ttl`, default 900 s; the expiry is stored in the map, so the kernel stops
watching even if the follower dies). Any container that starts inside the window is linked,
whoever created it, so keep the window short. A sibling is only watched from the moment it
is linked, so its first few milliseconds are missed.

Offline check of the linking logic: `python3 -m agentproctor.siblings --selftest`.

### Repro (throwaway containers only)

```
docker run -d --rm --name ap-agent -v /var/run/docker.sock:/var/run/docker.sock docker:cli sleep 900
ID=$(docker inspect -f '{{.Id}}' ap-agent)
CG=$(stat -c %i /sys/fs/cgroup/system.slice/docker-$ID.scope)
# repo root; the collector and the follower both need root
sudo sh -c "./collector/collect --siblings-map /sys/fs/bpf/ap_siblings $CG 2>> /tmp/ap.err \
  | python3 -m agentproctor.siblings --container $ID --siblings-map /sys/fs/bpf/ap_siblings \
  > /tmp/ap.jsonl 2>> /tmp/ap.err"
# in another terminal:
docker exec ap-agent docker run -d --name ap-sibling --privileged alpine sleep 600
docker exec ap-sibling sh -c 'echo from-sibling'
```

Expected: records of `ap-sibling`'s cgroup carry `"sibling_of":"<agent id>"`; the agent's
own records carry no `sibling_of`; a container started outside the window never appears.
Add `--enforce --rules mount` to the collector and `docker exec ap-sibling mount -t tmpfs
none /mnt` fails with EPERM and a `"blocked":true` record. (`--rules mount` leaves the
Docker socket open so the agent can still create the sibling.)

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
is never blocked). `--enforce` requires a cgroup id (it refuses to run
host-wide) and a kernel with `bpf` in `/sys/kernel/security/lsm`. Without `--enforce` the
hooks are not even loaded.

A denied call still produces its normal record at syscall exit (`ret` is `-1`, i.e. `-EPERM`), with one
extra key: `"blocked":true`. The key is absent on calls that were not denied, so the
schema stays compatible with `agentproctor/sources/ebpf.py`, which ignores it.
Limits: only the legacy `mount(2)` path hits `sb_mount` (not `fsmount`/`move_mount`), and
the docker rule matches unix socket paths ending in `docker.sock`.

## Lost events

Every 5 seconds, and once on exit, the collector prints a line on stderr (stdout stays
pure JSON):

```
collector: drops ringbuf_full=0(+0) no_entry_state=0(+0) entry_failed=0(+0)
```

The numbers are totals since start, with the change since the last line in brackets.

- `ringbuf_full`: the ring buffer had no room. Nothing was lost silently, but that event is gone.
- `no_entry_state`: an `execve` or `mount` finished with no saved entry state (for a watched cgroup).
- `entry_failed`: `sys_enter` could not allocate its state.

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
