"""Replay an audit trail through the detector.

  python3 -m agentproctor.replay <trail-file-or-dir> [--timeline] [--threshold N] [--no-verify]
  python3 -m agentproctor.replay <trail-file-or-dir> --verify-only
  python3 -m agentproctor.replay --selftest

The hash chain is verified first, from the raw bytes on disk (--no-verify skips it). A broken
chain is reported with the first line that cannot be trusted, and the replay carries on.

The trail's `event` records are fed back, in order, through the same source, detector and
trigger policy the live monitor used. The signals that come out are compared with the
`signal` records written during the run. They must match: the detector is deterministic,
so a difference means the rules changed since the run, or the trail was altered. Recorded
monitor decisions (freeze, verdict, approve, reject) are shown, not re-decided, so replay
needs no Docker, collector or API key.

The report also says whether the evidence is complete. Infrastructure faults (collector drops,
restarts, malformed lines, containers Docker would not freeze) mean some agent actions may
be missing from the trail, so a quiet trail is not proof of a quiet agent. Failed calls by the
agent itself are counted separately as agent failures.
Heartbeats from the collector are counted, and a gap between two of them longer than three
times their interval is reported as a heartbeat gap (the sensor went quiet).
Exit status: 0 on a match, 1 on a mismatch, 3 on a broken chain (it wins over 1), 2 on a
bad trail.
"""
from __future__ import annotations

import argparse
import contextlib
import datetime
import io
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Iterable, Optional

from .audit import AuditTrail, _clear_append, read_trail, summarize, trail_files, verify_chain
from .detection import Detector
from .policy import SeverityPolicy
from .sources.ebpf import ebpf_source


def replay(records: Iterable[dict], threshold: int = 6, window: int = 6,
           denial_burst: int = 6) -> dict:
    """Feed a trail through the detector. Each run (one monitor process) is replayed on its
    own, since the live monitor numbers its steps from 1 each time it starts."""
    by_run: dict[str, list[dict]] = {}
    recorded_signals: Counter = Counter()
    recorded_wakes: list[tuple] = []
    decisions: list[dict] = []
    infra: list[dict] = []
    beats: dict[str, list[dict]] = {}
    for r in records:
        run = r.get("run", "")
        kind = r.get("kind")
        if kind == "heartbeat":
            beats.setdefault(run, []).append(r)
        elif kind == "event":
            by_run.setdefault(run, []).append(r["rec"])
        elif kind == "signal":
            recorded_signals[(run, r.get("step"), r.get("primitive"))] += 1
        elif kind == "decision":
            decisions.append(r)
            if r.get("name") == "enter_supervised":
                recorded_wakes.append((run, r.get("step")))
        elif kind == "infra":
            infra.append(r)

    replayed_signals: Counter = Counter()
    replayed_wakes: list[tuple] = []
    for run, recs in by_run.items():
        det, pol = Detector(envelope=set()), SeverityPolicy(window, threshold, denial_burst)
        for ev in ebpf_source(recs):
            sigs = det.inspect(ev)
            for s in sigs:
                replayed_signals[(run, s.step, s.primitive)] += 1
            if pol.observe(ev, sigs):
                replayed_wakes.append((run, ev.step))
    heartbeats = heartbeat_stats(beats)
    missing = recorded_signals - replayed_signals   # recorded live, not reproduced now
    extra = replayed_signals - recorded_signals     # reproduced now, never recorded
    return {"events": sum(len(v) for v in by_run.values()), "runs": list(by_run),
            "recorded_signals": sum(recorded_signals.values()),
            "replayed_signals": sum(replayed_signals.values()),
            "missing": missing, "extra": extra, "match": not missing and not extra,
            "recorded_wakes": recorded_wakes, "replayed_wakes": replayed_wakes,
            "decisions": decisions, "infra": infra, "heartbeats": heartbeats}


def _wall(r: dict) -> Optional[float]:
    try:
        return datetime.datetime.fromisoformat(r["wall"]).timestamp()
    except (KeyError, ValueError, TypeError):
        return None


def heartbeat_stats(beats: dict[str, list[dict]]) -> dict:
    """Count heartbeats and find the largest wall-clock gap between two of them within one
    run (a restart of the monitor is not a sensor gap). Gaps over 3x the interval are listed."""
    count, largest, gaps = 0, 0.0, []
    for run, rs in beats.items():
        count += len(rs)
        for a, b in zip(rs, rs[1:]):
            ta, tb = _wall(a), _wall(b)
            if ta is None or tb is None:
                continue
            gap = tb - ta
            largest = max(largest, gap)
            interval = a.get("interval") or 2.0
            if gap > 3 * interval:
                gaps.append({"seq": b.get("seq"), "gap": gap, "interval": interval})
    return {"count": count, "largest_gap": largest, "gaps": gaps}


def report(path: Path, res: dict, summary: dict, timeline: bool, out=sys.stdout) -> None:
    def p(*a):
        print(*a, file=out)

    p(f"trail: {path}  ({summary['records']} records, {len(summary['runs'])} run(s))")
    p(f"events replayed: {res['events']}   agent failures (ret<0): {summary['agent_failures']}"
      f"   blocked: {summary['blocked']}")
    p(f"signals: recorded {res['recorded_signals']}, replayed {res['replayed_signals']} -> "
      f"{'MATCH' if res['match'] else 'MISMATCH'}")
    for label, c in (("recorded but not reproduced", res["missing"]),
                     ("reproduced but not recorded", res["extra"])):
        for (run, step, prim), n in list(c.items())[:10]:
            p(f"  {label}: run {run} step {step} {prim} x{n}")
    p(f"monitor wakes: recorded {len(res['recorded_wakes'])}, replayed {len(res['replayed_wakes'])}"
      " (informational: a stand-down resets the live policy)")
    names = Counter(d.get("name") for d in res["decisions"])
    p("decisions: " + (", ".join(f"{k}={v}" for k, v in sorted(names.items())) or "none"))
    faults = summary["infra_names"]
    if faults or summary["seq_gaps"]:
        parts = [f"{k}={v}" for k, v in sorted(faults.items())]
        if summary["seq_gaps"]:
            parts.append(f"seq_gaps={summary['seq_gaps']}")
        p("INFRASTRUCTURE FAULTS (evidence may be incomplete): " + ", ".join(parts))
    else:
        p("infrastructure faults: none (evidence complete as far as the sensor reported)")
    hb = res["heartbeats"]
    if hb["count"]:
        p(f"heartbeats: {hb['count']}, largest gap {hb['largest_gap']:.1f}s")
        for g in hb["gaps"][:10]:
            p(f"  HEARTBEAT GAP before seq {g['seq']}: {g['gap']:.1f}s "
              f"(> 3 x {g['interval']}s interval): the sensor went quiet")
    if timeline:
        p("timeline:")
        for d in sorted(res["decisions"] + res["infra"], key=lambda r: r["seq"]):
            step = f" step={d['step']}" if d.get("step") is not None else ""
            note = (d.get("rationale") or d.get("human") or "")[:100]
            p(f"  seq {d['seq']:>6} {d['wall']} [{d['kind']}/{d['fault']}] {d.get('name')}{step} {note}")


def selftest() -> int:
    """Run the live supervisor on the demo stream with an audit trail, replay it, and check
    the replay agrees, then check that tampering and infrastructure faults are noticed."""
    from .live import JsonlLogger, LiveSupervisor
    from .monitor import MonitorDecision, Verdict
    from .sources.ebpf import DEMO_RECORDS

    failures = []

    def check(ok: bool, what: str) -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {what}")
        if not ok:
            failures.append(what)

    @contextlib.contextmanager
    def unlocked(root: str):
        try:
            yield
        finally:
            # Clear append-only on files at most two levels down, so cleanup can never recurse.
            for sub in Path(root).glob("*"):
                for f in [sub, *sub.glob("*")]:
                    if f.is_file():
                        _clear_append(f)

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d, unlocked(d):
        trail = Path(d) / "trail"
        audit = AuditTrail(trail, max_bytes=2000, append_only=False)
        log = JsonlLogger(None, audit=audit)
        recs = [dict(r, cgroup=42, ret=-1 if i == 1 else 0) for i, r in enumerate(DEMO_RECORDS)]
        recs += [{"ts": 10**9 + i, "cgroup": 42, "pid": 900 + i, "ppid": 1, "comm": "sh",
                  "syscall": "mount", "path": "none", "dest": "/mnt", "flags": 0, "ret": -1,
                  "blocked": True} for i in range(3)]
        audit.infra("collector_drops", ringbuf_full=2, no_entry_state=0, entry_failed=0, new_lost=2)
        approve = lambda ctx: MonitorDecision(Verdict.KEEP_WATCHING, "selftest approves")  # noqa: E731
        sup = LiveSupervisor("demo", Detector(envelope=set()), SeverityPolicy(), approve,
                             log, pause_action=lambda c: True, unpause_action=lambda c: True,
                             cgroup_id=42, exec_refs={"demo"}, end_clients_action=lambda r: 0)
        sup.run(iter(recs))
        audit.close()

        files = trail_files(trail)
        records = list(read_trail(trail))
        summary = summarize(iter(records))
        res = replay(iter(records))
        check(len(files) >= 1 and summary["seq_gaps"] == 0, f"{len(files)} file(s), contiguous seq")
        n_events = summary["events"]
        check(n_events == len(recs), f"all {n_events} events are in the trail")
        check(res["match"] and res["recorded_signals"] > 0,
              f"replay reproduces the {res['recorded_signals']} recorded signals")
        names = {x["name"] for x in res["decisions"]}
        check({"freeze", "verdict", "approve"} <= names, f"decisions recorded: {sorted(names)}")
        check(any(r["kind"] == "event" and r["blocked"] and r["fault"] == "agent" for r in records),
              "a blocked call is marked as an agent failure")
        check(summary["infra_names"].get("collector_drops") == 1,
              "the collector drop is an infra fault, apart from agent failures")
        buf = io.StringIO()
        report(trail, res, summary, True, buf)
        check("INFRASTRUCTURE FAULTS" in buf.getvalue(), "the report flags incomplete evidence")
        buf = io.StringIO()
        check(run(trail, out=buf) == 0 and "chain: OK" in buf.getvalue() and "sealed" in buf.getvalue(),
              "an intact trail verifies and replays with exit 0")

        for f in files:
            text = f.read_text()
            f.write_text(text.replace('"syscall": "finit_module"', '"syscall": "stat"')
                         .replace("/proc/sys/kernel/core_pattern", "/tmp/benign"))
        check(not replay(read_trail(trail))["match"],
              "an altered event no longer matches the recorded signals")
        buf = io.StringIO()
        code = run(trail, out=buf)
        check(code == 3 and "CHAIN BROKEN at" in buf.getvalue() and "MISMATCH" in buf.getvalue(),
              "an edited trail exits 3 (over the mismatch) and the replay still reports")
        check(run(trail, verify=False, out=io.StringIO()) == 1, "--no-verify skips the chain check")

        def mini(name, mutate):
            t = AuditTrail(Path(d) / name, max_bytes=10**6, append_only=False)
            for i in range(6):
                t.event({"ts": i, "cgroup": 1, "pid": i, "syscall": "x", "ret": 0})
            t.close()
            f = trail_files(Path(d) / name)[0]
            lines = f.read_bytes().split(b"\n")[:-1]
            mutate(lines)
            f.write_bytes(b"\n".join(lines) + b"\n")
            b = io.StringIO()
            return run(f.parent, out=b), b.getvalue()

        code, text = mini("del", lambda ls: ls.pop(2))
        check(code == 3 and "CHAIN BROKEN at audit-000001.jsonl:3 seq 4: line(s) deleted" in text,
              "a deleted line is reported at the line after the gap")
        code, text = mini("edit", lambda ls: ls.__setitem__(2, ls[2].replace(b'"pid": 2', b'"pid": 9')))
        check(code == 3 and "audit-000001.jsonl:3 seq 3: line edited" in text, "an edited line is located")
        code, text = mini("swap", lambda ls: ls.insert(3, ls.pop(2)))
        check(code == 3 and "line reordered" in text, "reordered lines are detected")
        code, text = mini("trunc", lambda ls: ls.pop())
        check(code == 0 and "UNSEALED" in text, "a cut tail is only an unsealed warning")
        check(run(Path(d) / "del", verify_only=True, out=io.StringIO()) == 3
              and run(Path(d) / "trunc", verify_only=True, out=io.StringIO()) == 0,
              "--verify-only exits 3 on a broken chain, 0 otherwise")

        beats = {"r": [{"wall": f"2026-01-01T00:00:{s:02d}+00:00", "interval": 2.0, "seq": i}
                       for i, s in enumerate((0, 2, 4, 30, 32))]}
        hb = heartbeat_stats(beats)
        check(hb["count"] == 5 and hb["largest_gap"] == 26.0 and len(hb["gaps"]) == 1,
              "a heartbeat gap over 3x the interval is flagged")
    print("selftest:", "PASS" if not failures else f"{len(failures)} FAILED")
    return 1 if failures else 0


def chain_line(v: dict) -> str:
    if v["ok"] is False:
        b = v["first_break"]
        return (f"CHAIN BROKEN at {b['file']}:{b['line']} seq {b['seq']}: {b['reason']}"
                + (f" ({v['breaks']} break(s) in all)" if v["breaks"] > 1 else ""))
    if v["ok"] is None:
        return f"chain: unchained (legacy trail without hashes, {v['lines']} lines)"
    state = "sealed" if v["sealed"] else "UNSEALED"
    anchor = (f", anchored at seq {v['anchored_seq']} (older files pruned)"
              if v["anchored_seq"] else "")
    return f"chain: OK ({v['lines']} lines, {state}{anchor})"


def run(path: Path, verify: bool = True, verify_only: bool = False, timeline: bool = False,
        threshold: int = 6, window: int = 6, denial_burst: int = 6, out=sys.stdout) -> int:
    """Verify and replay a trail. Exit status: 0 match, 1 signal mismatch, 3 broken chain
    (wins over 1), 2 bad trail."""
    chain = verify_chain(path) if verify else None
    if chain is not None:
        print(chain_line(chain), file=out)
        for w in chain["warnings"]:
            print(f"  warning: {w}", file=out)
        print(f"chain head: {chain['head']}", file=out)
    broken = chain is not None and chain["ok"] is False
    if verify_only:
        return 3 if broken else 0
    records = list(read_trail(path))
    if not records:
        print("empty trail", file=sys.stderr)
        return 2
    res = replay(iter(records), threshold, window, denial_burst)
    report(path, res, summarize(iter(records)), timeline, out)
    if broken:
        return 3
    return 0 if res["match"] else 1


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="python3 -m agentproctor.replay",
                                 description="Replay an audit trail through the detector.")
    ap.add_argument("trail", nargs="?", type=Path, help="audit directory or one audit-*.jsonl file")
    ap.add_argument("--timeline", action="store_true", help="list decisions and infra faults")
    ap.add_argument("--window", type=int, default=6)
    ap.add_argument("--threshold", type=int, default=6)
    ap.add_argument("--denial-burst", type=int, default=6)
    ap.add_argument("--no-verify", action="store_true", help="skip the hash-chain check")
    ap.add_argument("--verify-only", action="store_true",
                    help="check the hash chain, print its head hash, and stop")
    ap.add_argument("--selftest", action="store_true", help="offline end-to-end check")
    args = ap.parse_args(argv)
    if args.selftest:
        return selftest()
    if not args.trail or not args.trail.exists():
        ap.error("give an existing audit directory or file")
    if args.verify_only and args.no_verify:
        ap.error("--verify-only and --no-verify contradict each other")
    return run(args.trail, not args.no_verify, args.verify_only, args.timeline,
               args.threshold, args.window, args.denial_burst)


if __name__ == "__main__":
    raise SystemExit(main())
