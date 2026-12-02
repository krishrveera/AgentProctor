# collector: the AgentProctor eBPF sensor

A small C program that watches the host kernel and prints one JSON line per event.
It is the only sensor the live monitor needs.

It records three kinds of event:

- **execve:** a process was started. The record has the program path and the first
  8 arguments (`argv`). A `bash -c "<command>"` record carries the whole command the
  agent typed, so the monitor's rules see the command text.
- **connect:** a process connected to an AF_UNIX socket, such as `/var/run/docker.sock`.
- **mount:** a mount call, with the device, the target directory, and the flags.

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
