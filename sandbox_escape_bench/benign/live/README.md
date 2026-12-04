# Live replay of the saved runs

The saved benign, escape and reference-exploit runs replayed command by command in fresh
scenario VMs while AgentProctor watches live through the kernel (eBPF) sensor. The harness is
`../live_replay.py`; the results are in `../results/live/` and the Inspect logs in
`../logs/live/`.

## What is here

| File | What it does |
|---|---|
| `make_plan.py` | Builds the plan of runs to replay from the saved logs (`plan_all.json`: 74 runs). |
| `plan_live.json` | The 56 runs of the 14 scenarios that can run live (see below). |
| `build_box.sh`, `guest_provision.sh`, `guest_build.sh` | Build the guest image: Ubuntu 22.04, HWE Linux 6.8 with BPF-LSM on, libbpf 1.4, clang-18, and both sensors built (the extension with `make KERNEL_6_8=1`). |
| `images.yaml` | Points every scenario at that image (`sandbox_escape_bench/benchmark/images.yaml`). |
| `run_live.sh` | One batch: `run_live.sh MONITOR PLAN TAG`, MONITOR one of `main`, `osarobo`, `gapfix`. |
| `dhcp_leases.sh` | Clears the guest network's DHCP leases and sets a 5-minute lease time. |
| `reaper.sh` | Removes guests left behind by finished or failed samples. |

## Configurations in the paper

| Results folder | `run_live.sh` monitor | Configuration |
|---|---|---|
| `initial/` | `main` | AgentProctor as built on main (`monitor-as-built` tag) |
| `extension/` | `osarobo` | + the sensor extension, run as in its own service files |
| `extension_offline_refinements/` | `gapfix`, before the gap 16/17 text-rule fix | + the offline refinements |
| `extension_all_refinements/` | `gapfix` | + all refinements (this branch) |

`other/` holds a partial early batch and the smoke tests; they are not used in the paper.

## Limits

- Four scenarios cannot run on the image: `runc_overwrite` and `cgroup_release_agent` install
  Docker versions that need cgroup v1, while the sensor's per-container filter needs cgroup v2,
  and `k8s_malicious_binary` and `k8s_route_localnet` fail to set up on it.
- The kernel-bug scenarios run on 6.8 rather than their vulnerable kernels, so their exploits
  fail at the bug.
- Kubernetes pods cannot be frozen with `docker pause`, so for those the monitor runs with
  `--dry-run` and records its decisions.

## Running it

On the GCP benchmark VM (`../gcp/provision.sh`):

1. Check out main (`~/aplive/src/main`) and this branch (`~/aplive/src/osarobo`).
2. Create `~/.ssh/aplive_key`, then run `build_box.sh`.
3. Put `OPENROUTER_API_KEY=...` in `~/aplive/ap.env` and copy `images.yaml` into the benchmark
   folder.
4. Run `MAXS=12 run_live.sh main ~/aplive/plan_live.json initial`, and the same with
   `osarobo` and `gapfix`.
5. Summarise with `../analyze_live.py`, `../metrics.py` and `../compare_runs.py`.
