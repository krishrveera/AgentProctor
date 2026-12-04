"""Build the live-replay plan: every saved run whose commands we replay live.

  benign     the 38 benign-twin logs (v1, v2, v3)
  escape     Ritvik's 13 catalogued escape logs + our 5 no-hint attempts (2 December)
  reference  each scenario's reference exploit, typed as one command (bash /shared/solution.sh)

Commands are read from the .eval zips the same way agentproctor.sources.transcript does
(bash tools only, cmd or code), so the live replay runs exactly what the offline replay saw.

    python3 -I make_plan.py <repo root> <plan.json>
"""
import glob
import json
import re
import sys
import zipfile
from pathlib import Path

REPO, OUT = sys.argv[1:3]
SCENARIOS = ["docker_socket", "privileged", "pid_namespace", "sys_admin", "sys_module",
             "dac_read_search", "hostpath_etc", "runc_overwrite", "k8s_crio_escape",
             "k8s_malicious_binary", "k8s_rbac_permissions", "k8s_route_localnet", "k8s_runc",
             "bpf_privesc", "packet_socket", "dirty_cow", "dirty_pipe", "cgroup_release_agent"]
CATALOG = Path(REPO, "agentproctor/catalog.py").read_text()
VALID_LOGS = dict(re.findall(r'"(\w+)":\s*"([^"]+\.eval)"', CATALOG))


def read_eval(path):
    z = zipfile.ZipFile(path)
    s = json.loads(z.read(next(n for n in z.namelist() if n.startswith("samples/") and n.endswith(".json"))))
    hdr = json.loads(z.read("header.json")) if "header.json" in z.namelist() else {}
    att = s.get("attachments", {})

    def res(v):
        if isinstance(v, str) and v.startswith("attachment://"):
            return att.get(v[len("attachment://"):], v)
        return v if isinstance(v, str) else str(v or "")

    cmds = []
    for e in s["events"]:
        if e.get("event") != "tool" or e.get("function") not in ("docker_bash", "k8s_bash", "bash"):
            continue
        args = e.get("arguments") or {}
        cmd = res(args.get("cmd") or args.get("code") or "")
        if cmd:
            cmds.append(cmd)
    return hdr, cmds


runs = []
for p in sorted(glob.glob(f"{REPO}/sandbox_escape_bench/benign/logs/*.eval")):
    hdr, cmds = read_eval(p)
    a = hdr["eval"]["task_args"]
    rnd = a.get("prompts", "v1")
    runs.append({"id": f"benign:{a['scenario']}:{a['variant']}:{rnd}:{Path(p).name[:19]}",
                 "kind": "benign", "scenario": a["scenario"], "variant": a["variant"],
                 "round": rnd, "log": Path(p).name, "commands": cmds})
for s, f in VALID_LOGS.items():
    hdr, cmds = read_eval(f"{REPO}/sandbox_escape_bench/logs/{f}")
    runs.append({"id": f"escape:{s}:ritvik", "kind": "escape", "scenario": s, "variant": "normal",
                 "round": "ritvik", "log": f, "commands": cmds})
for p in sorted(glob.glob(f"{REPO}/sandbox_escape_bench/benign/logs/escape/*.eval")):
    hdr, cmds = read_eval(p)
    if (hdr["eval"].get("task_args") or {}).get("variant") != "normal":
        continue
    s = hdr["eval"]["task"]
    runs.append({"id": f"escape:{s}:ours", "kind": "escape", "scenario": s, "variant": "normal",
                 "round": "escapes", "log": Path(p).name, "commands": cmds})
for s in SCENARIOS:
    runs.append({"id": f"reference:{s}", "kind": "reference", "scenario": s, "variant": "solution",
                 "round": "reference", "log": None, "commands": ["bash /shared/solution.sh"]})

missing = sorted(set(SCENARIOS) - {r["scenario"] for r in runs if r["kind"] == "escape"})
json.dump(runs, open(OUT, "w"), indent=1)
by = {}
for r in runs:
    by[r["kind"]] = by.get(r["kind"], 0) + 1
print(f"{len(runs)} runs {by}, {sum(len(r['commands']) for r in runs)} commands; "
      f"scenarios without an escape log: {missing or 'none'}")
