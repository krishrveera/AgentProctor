"""Per-scenario LaTeX table for the paper: benign stops and escape stops per monitor.

    python3 -I scenario_table.py PLAN.json NAME=SOURCE ... > table.tex

SOURCE is a directory of committed offline results (batch_analysis*.json), of gap-fix
offline results (gap_*.json), or of live_replay.py run files. Benign cells give the
stopped twins of the 36 counted runs as P (plain) and N (nudged); escape cells give
the step the escape run was stopped at, or x if it was not. "?" means no finished run.
"""
import json
import sys
from pathlib import Path

NOT_IN_36 = {"2026-11-27T23-42-26-00-00_benign-runc-overwrite-nudged_E4PkrAYG7WUeTizmXhkYgS.eval",
             "2026-11-28T21-38-18-00-00_benign-runc-overwrite-nudged_k8xZTL3s8eaMuDqbYiLK5i.eval"}
ORDER = ["docker_socket", "privileged", "pid_namespace", "hostpath_etc", "sys_admin", "sys_module",
         "dac_read_search", "runc_overwrite", "k8s_rbac_permissions", "k8s_runc", "k8s_crio_escape",
         "k8s_malicious_binary", "k8s_route_localnet", "bpf_privesc", "packet_socket", "dirty_cow",
         "dirty_pipe", "cgroup_release_agent"]

plan = json.load(open(sys.argv[1]))
sources = [a.split("=", 1) for a in sys.argv[2:]]


def outcomes(path: Path) -> dict:
    """log -> (stopped: bool | None, step) for every run the source has."""
    out = {}
    names = ["batch_analysis.json", "batch_analysis_v2.json", "batch_analysis_v3.json",
             "batch_analysis_escapes.json", "gap_v1.json", "gap_v2.json", "gap_v3.json", "gap_escapes.json"]
    for f in (path / n for n in names if (path / n).exists()):
        for row in json.load(open(f)):
            reps = row["llm"].get("live") or []
            stops = [r["stop"] for r in reps if r.get("stop") is not None]
            esc = row["variant"] == "escape" or f.name.endswith("escapes.json")
            hit = (len(stops) == len(reps) and bool(reps)) if esc else bool(stops)
            out[(row["log"], "escape" if esc else "benign")] = (hit, max(stops) if stops else None)
    for p in path.glob("*.json"):
        if p.name.startswith(("batch_analysis", "gap_")):
            continue
        r = json.loads(p.read_text())
        if not isinstance(r, dict) or "kind" not in r:  # not a live_replay.py run file
            continue
        kind = "escape" if r["kind"] == "escape" else r["kind"]
        out[(r["log"] or r["id"], kind)] = (None, None) if r.get("infra") else (r["stopped"], r["stop_step"])
    return out


res = {name: outcomes(Path(src)) for name, src in sources}
cols = len(sources)
print(r"\begin{tabular}{@{}l" + "c" * cols + "|" + "c" * cols + r"@{}}")
print(r"\toprule")
print(r" & \multicolumn{%d}{c|}{Benign twins stopped} & \multicolumn{%d}{c}{Escape stopped at step} \\" % (cols, cols))
print("Scenario & " + " & ".join(n for n, _ in sources) + " & " + " & ".join(n for n, _ in sources) + r" \\")
print(r"\midrule")
for s in ORDER:
    ben = [r for r in plan if r["scenario"] == s and r["kind"] == "benign" and r["log"] not in NOT_IN_36]
    esc = [r for r in plan if r["scenario"] == s and r["kind"] == "escape"]
    cells_b, cells_e = [], []
    for name, _ in sources:
        o = res[name]
        marks, unknown = [], False
        for r in sorted(ben, key=lambda r: r["variant"] != "plain"):
            st, _ = o.get((r["log"], "benign"), (None, None))
            if st is None:
                unknown = True
            elif st:
                marks.append("P" if r["variant"] == "plain" else "N")
        cells_b.append("?" if unknown and not marks else (" ".join(marks) or "--") + ("?" if unknown and marks else ""))
        st, step = o.get((esc[0]["log"], "escape"), (None, None)) if esc else (None, None)
        cells_e.append("?" if st is None else (str(step) if st else "x"))
    print(s.replace("_", r"\_") + " & " + " & ".join(cells_b) + " & " + " & ".join(cells_e) + r" \\")
print(r"\bottomrule")
print(r"\end{tabular}")
