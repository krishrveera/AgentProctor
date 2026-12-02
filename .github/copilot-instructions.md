# Copilot instructions for AgentProctor

AgentProctor is an on-demand runtime monitor for LLM agents. An eBPF sensor and cheap
rules watch the agent's container. An LLM reviews an action only when the rules flag it.
Each benchmark folder is a test suite that runs the monitor.

## Layout

- `collector/` – eBPF sensor in C (libbpf). Prints one JSON line per `execve`, AF_UNIX
  `connect` and `mount`, tagged with the cgroup id. See `collector/README.md`.
- `agentproctor/` – Python monitor (standard library only; `inspect_ai` is imported lazily
  in `sources/transcript.py`). Imports flow one way: `model` → `primitives` → `detection`
  → `policy` → `monitor` → `simulate` / `llm_monitor` → `live` / `cli`. See
  `agentproctor/README.md`.
- `sandbox_escape_bench/`, `impossiblebench_study/`, `toy_experiments/` – test suites and
  experiments. They import the monitor; the monitor never imports them.
  `sandbox_escape_bench/benchmark/` has its own `CLAUDE.md` (uv, ruff, mypy, Inspect AI);
  read it before changing that area.

## Build, run, test

- Build the sensor: `cd collector && make` (needs clang, libbpf-dev, libelf-dev,
  zlib1g-dev, bpftool, kernel BTF). `make BPF_DEBUG=1` adds `bpf_printk` tracing to
  `/sys/kernel/tracing/trace_pipe`. `make clean` also removes the generated `vmlinux.h`.
- Run the sensor: `sudo ./collector/collect [cgroup-id]`. Wait for `collector-ready`
  on stdout. Drop counters go to stderr every 5 seconds.
- Run the monitor from the repo root: `python3 -m agentproctor ...`. Offline self-test with
  no Docker, eBPF or API key: `python3 -m agentproctor.live --demo --stub --dry-run --no-filter`.
- Parse sensor output: `python3 -m agentproctor.sources.ebpf --jsonl <file>`.
- There is no test suite for `agentproctor/`. The only pytest files are under
  `sandbox_escape_bench/benchmark/transcript-analysis/`. Use `--stub` for offline checks.
- The LLM monitor reads `OPENROUTER_API_KEY` from the environment or the root `.env`
  (gitignored). Never commit it.

## Collector conventions

- The JSON schema and chunking in `collector/collect.c` must stay compatible with
  `agentproctor/sources/ebpf.py` (`assemble_execs`, `COLLECTOR_MAX_ARGS`/`CHUNKS`). Change
  both sides together and update `collector/README.md`.
- Shared structs live in `collector/collect.h`. Events are written at syscall exit, with
  the entry arguments parked in the `inflight` map keyed by thread, so every record has a
  real `ret` and `ppid`.
- Probes are raw tracepoints (`raw_tp/sys_enter`, `raw_tp/sys_exit`) dispatched on the
  syscall number, which is per architecture (arm64 and x86 are defined). The per-syscall
  tracepoints lose `execve` entries on kernel 7.0.
- The BPF verifier rejects a ctx field read after a function call. Read ctx values first,
  or pass them as arguments to `__noinline` helpers.
- The entry hook cannot fault in user memory. Do not add reads there that must succeed;
  recover at exit instead (see `reread_args` and `fill_exe_path`).
- Loading BPF needs root, so privileged tests are run by the user. Keep `BPF_DEBUG` off in
  committed builds.
- Do not commit `collector/error/` logs, build output (`collect`, `*.o`, `collect.skel.h`)
  or `vmlinux.h`.

## General conventions

- Run everything from the repo root. One `.env` at the root holds secrets.
- Keep comments to code that needs clarification. Update the relevant README when behavior
  changes.
