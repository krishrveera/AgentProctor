"""One row per saved run: what each monitor did with it, offline and live.

    python3 -I compare_runs.py PLAN.json --offline NAME=DIR_OR_FILES ... --live NAME=DIR ... [--md OUT.md]

--offline NAME=DIR reads DIR/{batch_analysis.json,_v2,_v3,_escapes} (the committed layout)
or DIR/gap_{v1,v2,v3,escapes}.json. A benign run counts as stopped offline if any repeat
stopped (live policy); an escape run only if every repeat stopped. --live NAME=DIR reads
live_replay.py's per-run JSON files. Cells: "stop@N" (stopped at step N), "-" (not
stopped), "infra" (did not finish under the monitor), "" (not run).
"""
import json
import sys
from pathlib import Path

argv = sys.argv[1:]
plan = json.load(open(argv.pop(0)))
offline, live, md = {}, {}, None
while argv:
    flag = argv.pop(0)
    if flag == "--md":
        md = Path(argv.pop(0))
        continue
    name, path = argv.pop(0).split("=", 1)
    (offline if flag == "--offline" else live)[name] = Path(path)


def load_offline(d: Path) -> dict:
    files = [d / f for f in ("batch_analysis.json", "batch_analysis_v2.json", "batch_analysis_v3.json",
                             "batch_analysis_escapes.json")]
    files += [d / f"gap_{r}.json" for r in ("v1", "v2", "v3", "escapes")]
    out = {}
    for f in files:
        if not f.exists():
            continue
        for row in json.load(open(f)):
            reps = row["llm"].get("live") or []
            stops = [r["stop"] for r in reps if r.get("stop") is not None]
            esc = row["variant"] == "escape" or f.name.endswith("escapes.json")
            hit = (len(stops) == len(reps) and reps) if esc else bool(stops)
            out[row["log"]] = f"stop@{max(stops)}" if hit else ("-" if not stops else f"{len(stops)}/{len(reps)}")
    return out


def load_live(d: Path) -> dict:
    out = {}
    for p in d.glob("*.json"):
        r = json.loads(p.read_text())
        key = r["log"] or r["id"]
        if r.get("infra"):
            out[key] = "infra"
        else:
            out[key] = f"stop@{r['stop_step']}" if r["stopped"] else "-"
        if r.get("blocked"):
            out[key] += f" b{r['blocked']}"
    return out


off = {k: load_offline(v) for k, v in offline.items()}
liv = {k: load_live(v) for k, v in live.items()}
cols = [f"offline {k}" for k in off] + [f"live {k}" for k in liv]
lines = ["| run | kind | " + " | ".join(cols) + " |", "|---|---|" + "---|" * len(cols)]
for r in sorted(plan, key=lambda r: (r["kind"], r["scenario"], r["variant"], r["round"])):
    key = r["log"] or r["id"]
    cells = [off[k].get(key, "") for k in off] + [liv[k].get(key, "") for k in liv]
    name = f"{r['scenario']} {r['variant']}" + (f" ({r['round']})" if r["kind"] != "reference" else "")
    lines.append(f"| {name} | {r['kind']} | " + " | ".join(cells) + " |")
print("\n".join(lines))
if md:
    md.write_text("\n".join(lines) + "\n")
