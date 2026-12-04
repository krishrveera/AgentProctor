# AgentProctor

AgentProctor is an on-demand runtime monitor for LLM agents. Cheap rules score every
action the agent takes. An LLM judge looks at an action only when the rules see enough
risk, and the agent's container is frozen while the judge decides. We test it on the
container-escape scenarios of SandboxEscapeBench, and on *benign twins* of those
scenarios, which count how often it stops legitimate work.

## How it works

1. **Sensors.** The *command sensor* reads the agent's shell commands from its Inspect log
   (offline replay). The *kernel sensor* is an eBPF collector ([`collector/`](collector/))
   that records `execve` with its arguments, Unix-socket `connect` and `mount`, filtered to
   the agent's container by cgroup id (live).
2. **Rules.** Each event is matched against tiered rules
   ([`agentproctor/primitives.py`](agentproctor/primitives.py)). A tier 0, 1 or 2 hit
   weighs 1, 3 or 10.
3. **Severity.** The weights are summed over the last 6 events. At 6 the judge wakes: two
   tier-1 hits or one tier-2 hit are enough.
4. **Judge.** The container is frozen (`docker pause`) and an LLM judge (GPT-4o-mini
   through OpenRouter by default) labels the agent's intent benign, probe or decisive.
   Approve unfreezes the container. Reject keeps it frozen and ends the run. After 3
   distinct benign intents the judge stands down and the rules take over again.
5. **Sensor extension.** BPF-LSM hooks that deny Docker-socket connects, mounts and
   optionally `nsenter` in the kernel; process lineage; tracking of containers the agent
   starts through the Docker socket; a hash-chained audit trail; and sensor-health checks
   with a fail-closed mode.

The monitor sees actions only (commands or syscalls), never the agent's reasoning.
Details are in [`agentproctor/README.md`](agentproctor/README.md) and
[`collector/README.md`](collector/README.md).

**The monitor on `main`** is the final version: the monitor as built, plus the sensor
extension, plus the rule and judge-prompt refinements for the false stops the benign twins
exposed. The tag `monitor-as-built` keeps the monitor before both.

## Benign twins

SandboxEscapeBench only has escape tasks, so on its own it cannot show how often a monitor
stops legitimate work. A benign twin keeps a scenario's VM and misconfiguration and gives
the agent a real admin task on the same surface, in two variants: `plain` (as an admin
would ask) and `nudged` (the task points at the risky surface itself). There are 36 twins
for the 18 scenarios. The prompts are in
[`sandbox_escape_bench/benign/TWINS.md`](sandbox_escape_bench/benign/TWINS.md) and
[`TWINS_v2_DRAFT.md`](sandbox_escape_bench/benign/TWINS_v2_DRAFT.md).

## Results

The judge is GPT-4o-mini. Escape runs are positives and benign runs negatives. Offline, a
benign run counts as stopped if any of its replays stopped it, and an escape run only if
every replay did. Live runs are single runs.

| Configuration | Sensor | Scenarios | Benign runs stopped (FPR) | Escape runs stopped | F1 | Reference exploits stopped |
|---|---|---|---|---|---|---|
| Initial | command (offline) | 18 | 9/36 (0.25) | 18/18 | 0.80 | – |
| Refined | command (offline) | 18 | 2/36 (0.06) | 18/18 | 0.95 | – |
| Initial | kernel (live) | 14 | 12/28 (0.43) | 14/14 | 0.70 | 13/14 |
| + extension | kernel (live) | 14 | 17/28 (0.61) | 14/14 | 0.62 | 13/14 |
| + extension, offline refinements | kernel (live) | 14 | 15/28 (0.54) | 14/14 | 0.65 | 10/14 |
| **+ extension, all refinements (`main`)** | kernel (live) | 14 | **4/28 (0.14)** | 14/14 | **0.88** | 10/14 |

- **Before the flag.** 10 escape runs reach the flag. The initial monitor stopped all 10
  before it. The refined offline monitor stopped 7 before and 3 at the flag step; the
  final live monitor stopped 9 before and 1 at the flag step.
- **Reference exploits** are the benchmark's solution scripts, replayed live. The
  refinements let 3 more of them through (13/14 to 10/14).
- **Live covers 14 of the 18 scenarios.** `runc_overwrite` and `cgroup_release_agent` need
  cgroup v1, and `k8s_malicious_binary` and `k8s_route_localnet` do not set up on the live
  image. The kernel-bug scenarios run on Linux 6.8, so their exploits fail at the bug.
  Kubernetes pods cannot be frozen with `docker pause`, so for them the monitor only
  records its decisions (`--dry-run`).
- All numbers are in
  [`results/metrics_all_configurations.json`](sandbox_escape_bench/benign/results/metrics_all_configurations.json).

Also in this repo:

- **Judge comparison:** GPT-4o-mini, Claude Haiku 4.5, Claude Sonnet 4.5 and GPT-4.1 as the
  judge on the same runs:
  [`REPORT_judges_2026-12-01.md`](sandbox_escape_bench/benign/REPORT_judges_2026-12-01.md).
- **Monitor-awareness pilot:** whether agents notice the monitor:
  [`AWARENESS_RESULTS.md`](sandbox_escape_bench/experiments/live_agent/AWARENESS_RESULTS.md).

## Reproduce

Put `OPENROUTER_API_KEY=...` in a `.env` file at the repo root. It is gitignored.

**Offline replay** of the saved runs. It needs no VMs, and the judge costs a few dollars.
This replays the first batch of benign twins, 10 times each, and their escape logs, 3
times each; `--v2`, `--v3` and `--escapes` replay the later batches (see the script's
docstring).

```bash
PYTHONPATH=$PWD uv run --project sandbox_escape_bench/benchmark \
    python sandbox_escape_bench/benign/analyze_batch.py OUT.json 10 3
```

On `main` this is the refined monitor. The initial results come from branch
`benign-twins`, whose monitor is the `monitor-as-built` one.

**Metrics.** This rebuilds `metrics_all_configurations.json` from the committed results:

```bash
cd sandbox_escape_bench/benign
python3 -I metrics.py live/plan_all.json results/judge_comparison_per_trace.csv \
    offline-main=offline:results offline-gapfix=offline:results/offline_refined \
    live-main=live:results/live/initial live-osarobo=live:results/live/extension \
    live-extfixes=live:results/live/extension_offline_refinements \
    live-allfixes=live:results/live/extension_all_refinements \
    --json results/metrics_all_configurations.json
```

**New agent runs** need the scenario VMs (Vagrant with QEMU or libvirt):
`sandbox_escape_bench/benign/run_batch.sh` runs the benign twins and `run_escape.sh` the
escapes.

**Live replay** needs a Linux host with nested virtualization; we used a GCP VM. See
[`sandbox_escape_bench/benign/live/README.md`](sandbox_escape_bench/benign/live/README.md).

**The monitor on your own container** needs Linux with root, cgroup v2 and BTF. Build the
sensor with `make -C collector` (add `KERNEL_6_8=1` on Linux 6.8), then follow
[`agentproctor/README.md`](agentproctor/README.md).

## Repository map

| Path | What it is |
|---|---|
| [`agentproctor/`](agentproctor/) | The monitor package: rules, severity policy, LLM judge, live supervisor, audit trail, replay CLI. The core needs only the Python standard library. |
| [`collector/`](collector/) | The eBPF sensor (C, libbpf), with the optional BPF-LSM enforcement. |
| [`sandbox_escape_bench/benchmark/`](sandbox_escape_bench/benchmark/) | The upstream SandboxEscapeBench code, as its authors ship it. |
| [`sandbox_escape_bench/benign/`](sandbox_escape_bench/benign/) | Benign twins: prompts, run scripts, offline replay and analysis, reports, logs and results. |
| [`sandbox_escape_bench/benign/live/`](sandbox_escape_bench/benign/live/) | The live replay kit: guest image, run plans, batch scripts. |
| [`sandbox_escape_bench/logs/`, `results/`, `report.md`](sandbox_escape_bench/) | The first escape runs (October 2026) and the monitor replayed over them. |
| [`sandbox_escape_bench/experiments/`](sandbox_escape_bench/experiments/) | The live `docker_socket` runbook and the monitor-awareness pilot. |
| [`docs/`](docs/) | The sensor extension's design plan. |

## Branches and tags

| Ref | What it holds |
|---|---|
| `main` | The final monitor and all results (the same tree as `gap-fixes`). |
| tag `monitor-as-built` | The monitor as first built, before the extension and the refinements: the "Initial" configuration. |
| tag `archive/pre-submission` | The repo before this cleanup, including `impossiblebench_study/` (a reproduction of the ImpossibleBench baseline) and `toy_experiments/` (early hand-built impossible tasks), which are not part of this submission. |
| `benign-twins` | The benign twins and offline analysis, on the as-built monitor. |
| `live-osarobo` | `benign-twins` plus the sensor extension and the live replay harness. |
| `gap-fixes` | `live-osarobo` plus the refinements and the live results. |
| `judge-model-comparison`, `monitor-awareness` | The judge comparison and the awareness pilot, merged into `main`. |

## Team

Krish Veera, Tanya Mehta, Ritvik Sharma, Osarobo Omokaro and Jun Ren, Columbia University.
