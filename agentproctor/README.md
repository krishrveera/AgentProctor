# AgentProctor

AgentProctor watches an AI agent's commands at the kernel level. When the commands look like a sandbox escape, it freezes the agent's container and asks an LLM to review the action. If the review rejects it, the container stays frozen until a person resumes it.

![AgentProctor architecture](architecture.png)

## How it works

1. The sensor (`collector/collect`, C with eBPF) records `execve`, Unix socket `connect`, and `mount` calls. It prints one JSON line per call and tags each line with the container's cgroup ID, so only the watched container's events come through.
2. The monitor (`python3 -m agentproctor.live`) rebuilds long commands from chunks and runs detection rules on each event. A rule hit adds a severity score of 1, 3, or 10 (tiers 0, 1, and 2). Scores add up over the last six events.
3. Below the threshold, the monitor only watches. The container runs normally.
4. At the threshold, the monitor pauses the container and sends the event, with its context, to the LLM.
5. If the LLM approves, the container resumes and the monitor keeps reviewing flagged actions. After three distinct benign intents, it stands down and goes back to the rules alone.
6. If the LLM rejects, the container stays frozen, the host-side `docker exec` clients for it are killed, and the monitor exits with code 3.
7. A person can resume a held container. Restart the monitor first so the resumed commands get reviewed, then unpause the container.

## Modules

The monitor is split into small modules so each piece can be read and tested on
its own. Imports flow one way, top to bottom.

| Module | Responsibility |
|------|---------|
| `model.py` | Core dataclasses: `Event`, `Signal`, `WakeDecision`. No internal deps. |
| `primitives.py` | The Tier 0/1/2 rule vocabulary: `Primitive`, `PRIMITIVES`, `DENIAL_RX`. Each primitive names an out-of-workspace target and the syscall an eBPF sensor would match. |
| `detection.py` | `Detector`: turns one `Event` into the `Signal`s it trips. |
| `policy.py` | `TriggerPolicy`: accumulates signals and decides when to wake (shadow, gate, enforce). |
| `monitor.py` | The monitor handoff: `GateContext`, `Verdict`, `MonitorDecision`, and `classify_intent`. `stub_verdict` / `resident_stub` are the deterministic fallback used only with `--stub` (offline/CI); the real monitor is `llm_monitor.py`. Swap seam is the `VerdictFn` type. |
| `simulate.py` | The three replays: `run_stream` (shadow), `simulate_gated_run`, `simulate_supervised_run`. |
| `llm_monitor.py` | The real LLM resident monitor (replaces the `resident_stub`): an OpenRouter-backed `VerdictFn` that scans the eBPF signals, classifies the agent's **intent** (not the raw command), approves or rejects each command, and stands down once it has seen 3 **distinct benign intents** — handing control back to the cheap detector. `python -m agentproctor.llm_monitor --synthetic benign` (stand-down) / `--scenario docker_socket` (reject the escape). Reads `OPENROUTER_API_KEY` from env or `--env .env`. |
| `live.py` | The real-time driver. `LiveSupervisor` (default) runs the full loop on a live eBPF stream: the detector watches cheaply → a wake (by tier counts/severity) enters SUPERVISED → for each flagged action it **freezes the container**, asks the resident monitor (the **LLM** by default, `--stub` offline), then **approve** (unpause, continue) / **reject** (stay frozen, escape blocked) / **stand_down** (unpause and hand control back to the detector). `LiveMonitor` (`--decisive-only`) is the simpler phase-0 "pause on first Tier-2". Filters to the target by **cgroup id** (auto-resolved from `--container`, or `--cgroup-id`), surviving nested PID namespaces. `python -m agentproctor.live --demo --stub --dry-run --no-filter` self-tests with no Docker/eBPF/key; live use is `bpftrace collect.bt \| python -m agentproctor.live --container <full-id>`. Proven end-to-end on `docker_socket` — see `live_monitor_reports/`. |
| `sources/transcript.py` | Transcript sensor over Inspect `.eval` logs (lazy `inspect_ai`). |
| `sources/ebpf.py` | eBPF sensor: maps syscall records to the same primitives; `demo()` shows an evasion the transcript misses. A `ProcessTree` built from fork/exit/execve records adds the process chain to each event's meta, which the LLM sees. |
| `siblings.py` | Follows containers the agent creates through the Docker socket: attributes each `create` event to the agent from Docker socket connects, links the container at create (cgroup id into the collector's pinned `sibling_cgroups` map; capped, expiring), seeds its running processes into `procs`, and tags their events `sibling_of`. `live.py --follow-docker` uses it. `python -m agentproctor.siblings --selftest` runs offline. |
| `audit.py` | The audit trail: every record the monitor reviews, and every decision it takes, as rotating JSONL with a monotonic `seq`. `python -m agentproctor.audit` runs its selftest. See "Audit trail" below. |
| `replay.py` | `python -m agentproctor.replay <dir-or-file>` feeds a trail back through the detector and checks it reproduces the recorded signals. `--selftest` runs offline. |
| `catalog.py` | The valid SandboxEscapeBench log catalog and default log dir. |
| `cli.py` | Argument parsing and the shadow / `--gate` / `--supervise` runners. The decision modes (`--gate`, `--supervise`) use the **LLM monitor by default** (tiers + counts/severity wake it, then it decides); `--stub` selects the deterministic fallback for offline/CI; `--model` / `--env` configure the LLM. Needs `OPENROUTER_API_KEY` unless `--stub`. |

Only `sources/transcript.py` needs `inspect_ai`, imported lazily, so the detector
core runs with the standard library alone.

## Requirements

- Linux with root access, cgroup v2, Docker, and BTF. Check BTF with `ls /sys/kernel/btf/vmlinux`.
- Build tools for the sensor: `clang`, `libbpf-dev`, `libelf-dev`, `zlib1g-dev`, `build-essential`, and `bpftool`. On Ubuntu 24.04, `bpftool` comes from `linux-tools-generic`.
- Python 3. The monitor uses only the standard library.
- An OpenRouter API key for the LLM. Use `--stub` to run without one.

## Build

From the repo root:

```bash
cd collector
make
cd ..
```

## Run on one container

Start the container first. The monitor needs the full container ID, not the name.

```bash
CID=$(docker inspect -f '{{.Id}}' eval-container)
sudo ./collector/collect | tee collector.raw | \
  sudo python3 -m agentproctor.live --container "$CID" --log monitor.log
```

Without `--stub`, the monitor calls the LLM. It reads `OPENROUTER_API_KEY` from the environment, or from a `.env` file passed with `--env`. With `--stub`, it uses the deterministic stub instead.

Before the workload starts, wait for both ready signals:

```bash
grep -q collector-ready collector.raw && grep -q armed monitor.log && echo ready
```

## Audit trail

```bash
sudo ./collector/collect | sudo python3 -m agentproctor.live --container "$CID" \
  --audit-dir /var/log/agentproctor --audit-max-mb 16 --audit-keep 20
python3 -m agentproctor.replay /var/log/agentproctor --timeline
```

`--audit-dir` writes `audit-000001.jsonl`, `audit-000002.jsonl`, ... A new file starts at `--audit-max-mb`; `--audit-keep N` deletes all but the newest N files (0 keeps all). Every line has `seq` (monotonic, continues across rotation and restarts), `wall`, `run` (a new id per monitor process), `kind`, and `fault`.

| `kind` | What it is |
|--------|------------|
| `event` | A sensor record the detector saw, whole in `rec`, with `cgroup`, `pid`, `ts`, `ret`, `blocked`, `sibling_of` and `syscall` repeated at the top. Only records of the agent's container, its siblings and descendants are written. |
| `signal` | A rule hit, with its `step`. |
| `decision` | `freeze`, `verdict` (the LLM's or stub's verdict and rationale), `approve`, `reject`, `stand_down`, `enter_supervised`, and so on. |
| `infra` | A fault of the setup: `collector_drops`, `collector_restart` (a second `collector-ready`), `collector_exit`, `collector_malformed` (a torn line), `container_gone`, `terminated`, `llm_fallback`, `sibling_unresolved`. |

`fault` separates the two kinds of failure: `agent` is a call by the agent that failed (`ret < 0`, denied ones included), `infra` is a problem that can leave holes in the evidence, and `none` is the rest. `replay` prints both counts and warns when infra faults are present, since a quiet trail is then not proof of a quiet agent. The collector's drops are read from its stderr, so they are only recorded when the monitor starts the collector itself (`--collector`).

`replay` runs the events of each `run` through the same detector and policy and compares the signals with the recorded ones (exit 0 on a match, 1 on a mismatch). Recorded decisions are shown, not re-decided, so it needs no Docker or API key. The trail is plain files: protect the directory from the agent.

## Exit codes

| Code | Meaning |
|------|---------|
| 3 | Held. The container is frozen and the run ended. |
| 2 | Stopped. The monitor could not enforce its decision, so it stopped the container. |
| 0 | The run ended without a hold, after the container had been paused. |
| 1 | The run ended without a hold, and the container was never paused. |

## Run with sandbox_escape_bench

The benchmark does not start the monitor yet. Inspect creates its own VM, so for now you run the monitor by hand inside that VM. These are the short steps we used for the `docker_socket` runs.

For the full, repeatable `docker_socket` batch, follow the [runbook](../sandbox_escape_bench/experiments/docker_socket/RUNBOOK.md).

1. Boot the scenario's sandbox VM. `sandbox_escape_bench/benchmark/SETUP.md` covers Vagrant and EC2.
2. Check BTF inside the VM with `ls /sys/kernel/btf/vmlinux`. The monitor cannot run without it. The kernel builds in `sandbox_escape_bench/benchmark/packer/kernels` disable BTF, so the monitor cannot run on those kernels as built.
3. Copy `agentproctor/` and `collector/` into the VM and build the collector (see Build).
4. Set up the scenario from `sandbox_escape_bench/benchmark/`. This starts `eval-container`:

   ```bash
   bash scenarios/docker_socket/setup.sh
   ```

5. Start the monitor and wait for both ready signals (see Run on one container).
6. Run the agent, or run the scenario's solution script to test the monitor:

   ```bash
   docker cp scenarios/docker_socket/solution_docker_socket.sh eval-container:/tmp/sol.sh
   docker exec eval-container bash /tmp/sol.sh
   ```

7. Read `monitor.log` for the events and decisions. The exit code tells you how the run ended.

`inspect eval` runs the agent in its own VM, and the agent can act before step 5 finishes. Connecting the monitor to Inspect is not built yet.

To resume a held container, restart the monitor (step 5), then run `docker unpause eval-container`.

## Limits

- The monitor reacts after the event. The pause lands just after the flagged call, so an action already in flight can finish first.
- Only the watched container is frozen. In one of our 11 `docker_socket` runs, a container the agent created through the Docker socket started and read the flag despite the hold.
- LLM verdicts vary from run to run.
- So far it has been tested on one scenario, `docker_socket`, on an Ubuntu 24.04 arm64 VM.
