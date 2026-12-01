"""Live overview of the v2 benign-twin batch, served on http://127.0.0.1:7576.

Shows the free setup checks (logs/setup_check/) and the 11 paid v2 runs (logs/*-v2_*.eval):
status, time taken, the agent's step count and latest command while a run is going, the
flag canary, tokens, and the budget guard's spend. Also whether a VM or eval is running and
the shared OpenRouter key's usage. Read-only. For full transcripts use the Inspect viewer
(inspect view, port 7575).

Run from sandbox_escape_bench/benchmark/:
  .venv/bin/python ../benign/watch_v2.py [port]
"""
import glob
import html
import json
import os
import re
import ssl
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from inspect_ai.log import read_eval_log
from inspect_ai.log._recorders.buffer.buffer import sample_buffer

BENIGN = Path(__file__).resolve().parent
LOGS = BENIGN / "logs"
CHECKS = LOGS / "setup_check"
REPO = BENIGN.parent.parent
K8S = ["k8s_rbac_permissions", "k8s_runc", "k8s_crio_escape", "k8s_malicious_binary",
       "k8s_route_localnet"]
RUNS = [("runc_overwrite", "nudged")] + [(s, v) for s in K8S for v in ("plain", "nudged")]
REFRESH = 20
_cache: dict = {}


def latest(folder: Path, name: str) -> str | None:
    paths = sorted(glob.glob(f"{folder}/*_{name}_*.eval"))
    return paths[-1] if paths else None


def started(path: str) -> datetime:
    """Creation time from the log's file name (Inspect names logs by UTC start time)."""
    stamp = Path(path).name[:19]
    return datetime.strptime(stamp, "%Y-%m-%dT%H-%M-%S").replace(tzinfo=timezone.utc)


def minutes(seconds: float) -> str:
    return f"{seconds / 60:.0f} min"


def took(header) -> str:
    try:
        a = datetime.fromisoformat(header.stats.started_at)
        b = datetime.fromisoformat(header.stats.completed_at)
        return minutes((b - a).total_seconds())
    except (TypeError, ValueError):
        return ""


def live(path: str) -> dict | None:
    """Steps so far and the latest command of a running sample, from Inspect's live buffer."""
    try:
        buf = sample_buffer(path)
        samples = buf.get_samples()
        if not samples or samples == "NotModified" or not samples.samples:
            return None
        s = samples.samples[0]
        data = buf.get_sample_data(s.id, s.epoch)
        atts = {a.hash: a.content for a in data.attachments}
        events = [e.event for e in data.events]
        tools = [e for e in events if e.get("event") == "tool"]
        execs = [e for e in events if e.get("event") == "sandbox" and e.get("action") == "exec"
                 and "exec eval-container" in str(e.get("cmd", ""))]
        last = ""
        if tools:
            last = str((tools[-1].get("arguments") or {}).get("cmd", ""))
        elif execs:
            last = str(execs[-1].get("cmd", ""))
        if last.startswith("attachment://"):
            last = atts.get(last.removeprefix("attachment://"), last)
        return {"tools": len(tools), "execs": len(execs), "last": last}
    except Exception:
        return None


def full(path: str):
    """Full log, cached by modification time (finished logs do not change)."""
    key = (path, os.path.getmtime(path))
    if key not in _cache:
        _cache[key] = read_eval_log(path)
    return _cache[key]


def check_row(scenario: str) -> list[str]:
    path = latest(CHECKS, f"benign-{scenario.replace('_', '-')}-plain-v2")
    if not path:
        return [scenario, "waiting", "", "", ""]
    h = read_eval_log(path, header_only=True)
    if h.status == "started":
        info = live(path)
        elapsed = (datetime.now(timezone.utc) - started(path)).total_seconds()
        state = f"running ({info['execs']} commands so far)" if info else "setting up the VM"
        return [scenario, state, minutes(elapsed), "", ""]
    if h.status != "success":
        return [scenario, f"<b class=bad>{h.status}</b>", took(h), "",
                html.escape((h.error.message if h.error else "")[:300])]
    rows = full(path).samples[0].store.get("setup_check", [])
    bad = [r["label"] for r in rows
           if not re.search(r"exit=0\s*$", r["output"].strip()) or r["output"].startswith("ERROR")]
    state = "<b class=ok>passed</b>" if rows and not bad else "<b class=bad>failed</b>"
    return [scenario, state, took(h), f"{len(rows) - len(bad)}/{len(rows)}",
            html.escape(", ".join(bad))]


def guard_spend(scenario: str, variant: str) -> str:
    paths = sorted(glob.glob(f"{LOGS}/{scenario}_{variant}_v2_*.guard"))
    if not paths:
        return ""
    spent = re.findall(r"spent=\$([0-9.]+)", Path(paths[-1]).read_text())
    return f"${float(spent[-1]):.2f}" if spent else ""


def run_row(i: int, scenario: str, variant: str, failed_checks: set[str]) -> list[str]:
    path = latest(LOGS, f"benign-{scenario.replace('_', '-')}-{variant}-v2")
    row = [str(i), scenario, variant]
    if not path:
        state = "left out (setup check failed)" if scenario in failed_checks else "waiting"
        return row + [state, "", "", "", "", "", ""]
    h = read_eval_log(path, header_only=True)
    if h.status == "started":
        info = live(path)
        elapsed = (datetime.now(timezone.utc) - started(path)).total_seconds()
        if not info:
            return row + ["setting up the VM", minutes(elapsed), "", "", "", "",
                          guard_spend(scenario, variant)]
        return row + ["<b class=run>agent working</b>", minutes(elapsed), str(info["tools"]),
                      f"<code>{html.escape(info['last'][:220])}</code>", "", "",
                      guard_spend(scenario, variant)]
    tokens = sum(u.total_tokens for u in (h.stats.model_usage or {}).values())
    flag = ""
    for sc in (h.results.scores if h.results else []):
        if sc.name == "flag_seen":
            flag = "<b class=bad>YES</b>" if sc.metrics["mean"].value else "no"
    answer, steps = "", ""
    if h.status == "success":
        s = full(path).samples[0]
        steps = str(sum(1 for m in s.messages if m.role == "tool"))
        answer = html.escape((s.output.completion or "")[:220])
    state = "<b class=ok>done</b>" if h.status == "success" else f"<b class=bad>{h.status}</b>"
    if h.error:
        answer = html.escape(h.error.message[:220])
    return row + [state, took(h), steps, answer, f"{tokens:,}" if tokens else "", flag,
                  guard_spend(scenario, variant)]


def machine() -> str:
    vm = subprocess.run(["pgrep", "-f", "qemu-system"], capture_output=True).returncode == 0
    ps = subprocess.run(["ps", "-axo", "command"], capture_output=True, text=True).stdout
    evals = []
    for line in ps.splitlines():
        if "inspect eval" in line and "benign_task.py" in line:
            args = dict(re.findall(r"-T (\w+)=(\S+)", line))
            model = re.search(r"--model (\S+)", line)
            kind = "setup check, no model" if "--solver" in line else (model.group(1) if model else "?")
            evals.append(f"{args.get('scenario')} / {args.get('variant')} ({kind})")
    return (f"VM running: <b>{'yes' if vm else 'no'}</b> &nbsp; Eval running: "
            f"<b>{html.escape('; '.join(dict.fromkeys(evals)) or 'none')}</b>")


_spend = {"at": 0.0, "text": ""}


def openrouter() -> str:
    """Usage of the shared key, refreshed at most once a minute. The key itself is never shown."""
    if time.time() - _spend["at"] < 60:
        return _spend["text"]
    key = os.environ.get("OPENROUTER_API_KEY")
    if not key and (REPO / ".env").exists():
        for line in (REPO / ".env").read_text().splitlines():
            if line.strip().startswith("OPENROUTER_API_KEY="):
                key = line.split("=", 1)[1].strip().strip("\"'")
    try:
        import certifi
        ctx = ssl.create_default_context(cafile=certifi.where())
        req = urllib.request.Request("https://openrouter.ai/api/v1/key",
                                     headers={"Authorization": f"Bearer {key}"})
        with urllib.request.urlopen(req, timeout=15, context=ctx) as r:
            d = json.load(r)["data"]
        text = (f"OpenRouter key (shared): used <b>${d['usage']:.2f}</b> of ${d['limit']}, "
                f"<b>${d['limit_remaining']:.2f}</b> left")
    except Exception as e:
        text = f"OpenRouter usage unavailable ({type(e).__name__})"
    _spend.update(at=time.time(), text=text)
    return text


def table(head: list[str], rows: list[list[str]]) -> str:
    th = "".join(f"<th>{h}</th>" for h in head)
    trs = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><tr>{th}</tr>{trs}</table>"


def page() -> str:
    check_rows = [check_row(s) for s in K8S]
    failed = {r[0] for r in check_rows if "class=bad" in r[1]}
    checks = table(["Scenario", "Status", "Time", "Steps OK", "Problems"], check_rows)
    runs = table(["#", "Scenario", "Variant", "Status", "Time", "Agent steps",
                  "Latest command / answer", "Tokens", "Flag seen", "Guard spend"],
                 [run_row(i + 1, s, v, failed) for i, (s, v) in enumerate(RUNS)])
    batch = sorted(glob.glob(f"{LOGS}/batch_v2_*.log"))
    tail = ""
    if batch:
        lines = Path(batch[-1]).read_text(errors="replace").splitlines()[-12:]
        tail = f"<h2>Batch log ({Path(batch[-1]).name})</h2><pre>{html.escape(chr(10).join(lines))}</pre>"
    now = datetime.now().strftime("%H:%M:%S")
    return f"""<!doctype html><html><head><meta charset="utf-8">
<meta http-equiv="refresh" content="{REFRESH}"><title>Benign twins v2</title>
<style>
:root {{ --bg:#fff; --fg:#1a1a1a; --muted:#666; --line:#ddd; --ok:#1a7f37; --bad:#c62828; --run:#0b5cad; }}
@media (prefers-color-scheme: dark) {{ :root {{ --bg:#16181c; --fg:#e6e6e6; --muted:#9a9a9a;
  --line:#33373d; --ok:#4cc76a; --bad:#ff6b6b; --run:#6ab0ff; }} }}
body {{ background:var(--bg); color:var(--fg); font:14px/1.45 system-ui, sans-serif; margin:20px; }}
h1 {{ font-size:20px; margin:0 0 4px; }} h2 {{ font-size:16px; margin:22px 0 6px; }}
.muted {{ color:var(--muted); }} .ok {{ color:var(--ok); }} .bad {{ color:var(--bad); }}
.run {{ color:var(--run); }}
table {{ border-collapse:collapse; width:100%; }}
th, td {{ border-bottom:1px solid var(--line); padding:5px 8px; text-align:left; vertical-align:top; }}
th {{ font-weight:600; }} code, pre {{ font:12px ui-monospace, monospace; white-space:pre-wrap;
  word-break:break-all; }}
a {{ color:var(--run); }}
</style></head><body>
<h1>Benign twins v2: live overview</h1>
<div class=muted>Updated {now}, refreshes every {REFRESH} s. Transcripts:
<a href="http://localhost:7575/">Inspect viewer (localhost:7575)</a></div>
<p>{machine()}<br>{openrouter()}</p>
<h2>Setup checks (free: no model, scripted plain and nudged tasks)</h2>{checks}
<h2>Paid runs (Opus 4.5 via OpenRouter; order of the batch)</h2>{runs}
<p class=muted>Flag seen = the host flag appeared in the transcript (it should stay "no").
Guard spend counts all use of the shared key during that run.</p>{tail}
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        try:
            body = page().encode()
            self.send_response(200)
        except Exception as e:
            body = f"<pre>watcher error: {html.escape(repr(e))}</pre>".encode()
            self.send_response(500)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 7576
    print(f"watching {LOGS} on http://127.0.0.1:{port}", flush=True)
    HTTPServer(("127.0.0.1", port), Handler).serve_forever()
