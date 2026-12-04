"""Audit trail: every record the monitor sees, and every decision it takes, as JSONL.

One stream, in a directory, in files named `audit-000001.jsonl`, `audit-000002.jsonl`, ...
Each line has the same header:

  seq    monotonic sequence number; it continues across rotation and across restarts
  wall   UTC wall-clock time the line was written
  run    random id of the process that wrote it (a new id after a restart)
  kind   "event"    a sensor record the monitor saw, kept whole in `rec` so it can be replayed
         "signal"   a detector hit on an event (`step` is the event's step)
         "decision" a monitor action: pause/freeze, approve, reject, stand_down, LLM verdict...
         "infra"    a problem of the setup, not of the agent: collector drops or restarts,
                    a container Docker would not freeze, an LLM service failure
  fault  "agent"  the agent's own call failed (event with ret < 0, blocked ones included)
         "infra"  the evidence is incomplete or the monitor could not act
         "none"   everything else

An event line also repeats the fields people filter on (cgroup, pid, ts, ret, blocked,
sibling_of, syscall). Standard library only.
"""
from __future__ import annotations

import datetime
import json
import os
import re
import secrets
import threading
from pathlib import Path
from typing import Iterator, Optional

DEFAULT_MAX_BYTES = 16 * 1024 * 1024
_NAME = re.compile(r"^audit-(\d{6})\.jsonl$")
_RESERVED = {"seq", "wall", "run", "kind", "fault", "name", "rec"}

# Logger events that describe a failure of the setup rather than a verdict on the agent.
INFRA_EVENTS = {"container_gone", "terminated", "llm_fallback", "sibling_unresolved",
                "collector_drops", "collector_restart", "collector_exit", "collector_malformed"}


def trail_files(path: Path) -> list[Path]:
    """The trail's files in write order. `path` is a directory or a single file."""
    path = Path(path)
    if path.is_file():
        return [path]
    return sorted(p for p in path.iterdir() if _NAME.match(p.name))


def read_trail(path: Path) -> Iterator[dict]:
    """Yield every record of a trail, oldest first. A torn last line (a crash while
    writing) is skipped."""
    for f in trail_files(path):
        with open(f) as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue


class AuditTrail:
    def __init__(self, directory: Path, max_bytes: int = DEFAULT_MAX_BYTES, keep: int = 0):
        """`max_bytes` is the size at which a file is closed and the next one started.
        `keep` is how many files to retain (0 keeps all); older ones are deleted."""
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.max_bytes = max(1, max_bytes)
        self.keep = keep
        self.run = secrets.token_hex(4)
        self._lock = threading.Lock()
        self._fh = None
        self._size = 0
        self._index = 0
        self.seq = 0
        self._resume()

    def _resume(self) -> None:
        files = trail_files(self.dir)
        if not files:
            return
        last = files[-1]
        self._index = int(_NAME.match(last.name).group(1))
        for rec in read_trail(last):
            self.seq = max(self.seq, rec.get("seq", 0))
        if not self.seq and len(files) > 1:  # newest file empty or torn: look one back
            for rec in read_trail(files[-2]):
                self.seq = max(self.seq, rec.get("seq", 0))
        self._size = last.stat().st_size
        self._fh = open(last, "a")

    def _rotate(self) -> None:
        if self._fh:
            self._fh.close()
        self._index += 1
        self._fh = open(self.dir / f"audit-{self._index:06d}.jsonl", "a")
        self._size = 0
        if self.keep > 0:
            for old in trail_files(self.dir)[:-self.keep]:
                old.unlink()

    def _write(self, kind: str, fault: str, durable: bool, **fields) -> int:
        with self._lock:
            self.seq += 1
            wall = datetime.datetime.now(datetime.timezone.utc).isoformat()
            body = {k: v for k, v in fields.items() if k not in _RESERVED or k in ("name", "rec")}
            line = json.dumps({"seq": self.seq, "wall": wall, "run": self.run,
                               "kind": kind, "fault": fault, **body}) + "\n"
            if self._fh is None or (self._size and self._size + len(line) > self.max_bytes):
                self._rotate()
            self._fh.write(line)
            self._fh.flush()
            if durable:
                os.fsync(self._fh.fileno())
            self._size += len(line)
            return self.seq

    def event(self, rec: dict) -> int:
        ret = rec.get("ret")
        failed = isinstance(ret, int) and ret < 0
        return self._write(
            "event", "agent" if failed else "none", False,
            cgroup=rec.get("cgroup"), pid=rec.get("pid"), ts=rec.get("ts"), ret=ret,
            blocked=bool(rec.get("blocked")), sibling_of=rec.get("sibling_of"),
            syscall=rec.get("syscall"), rec=rec)

    def log(self, name: str, **fields) -> int:
        """Record a monitor action or an infrastructure fact. `signal` hits get their own kind."""
        fields.pop("ts", None)
        if name == "signal":
            return self._write("signal", "none", False, name=name, **fields)
        if name in INFRA_EVENTS:
            return self._write("infra", "infra", True, name=name, **fields)
        fault = "infra" if fields.get("ok") is False else "none"
        return self._write("decision", fault, True, name=name, **fields)

    def infra(self, name: str, **fields) -> int:
        return self._write("infra", "infra", True, name=name, **fields)

    def close(self) -> None:
        with self._lock:
            if self._fh:
                self._fh.close()
                self._fh = None


def summarize(records: Iterator[dict]) -> dict:
    """Counts for a trail, plus the integrity facts a reader needs before trusting it."""
    out = {"records": 0, "events": 0, "signals": 0, "decisions": 0, "infra": 0,
           "agent_failures": 0, "blocked": 0, "runs": [], "seq_gaps": 0,
           "infra_names": {}}
    last = None
    for r in records:
        out["records"] += 1
        kind = r.get("kind")
        key = {"event": "events", "signal": "signals", "decision": "decisions",
               "infra": "infra"}.get(kind)
        if key:
            out[key] += 1
        if r.get("fault") == "agent":
            out["agent_failures"] += 1
        if kind == "event" and r.get("blocked"):
            out["blocked"] += 1
        if kind == "infra":
            out["infra_names"][r.get("name")] = out["infra_names"].get(r.get("name"), 0) + 1
        if r.get("run") and r["run"] not in out["runs"]:
            out["runs"].append(r["run"])
        if last is not None and r.get("seq") != last + 1:
            out["seq_gaps"] += 1
        last = r.get("seq")
    return out


def selftest() -> int:
    """Offline check of writing, rotation, resume, and the summary. Returns 0 on success."""
    import tempfile
    failures = []

    def check(ok: bool, what: str) -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {what}")
        if not ok:
            failures.append(what)

    with tempfile.TemporaryDirectory() as d:
        a = AuditTrail(Path(d), max_bytes=600, keep=0)
        for i in range(12):
            a.event({"ts": i, "cgroup": 7, "pid": 100 + i, "syscall": "mount", "ret": -1 if i == 3 else 0,
                     "blocked": i == 3, "sibling_of": "abc" if i == 4 else None})
        a.log("pause", step=3, ok=True)
        a.log("container_gone", step=4)
        a.log("signal", step=3, tier=2)
        a.close()
        files = trail_files(Path(d))
        recs = list(read_trail(Path(d)))
        check(len(files) > 1, f"rotation produced {len(files)} files")
        check([r["seq"] for r in recs] == list(range(1, 16)), "seq is 1..15 across files")
        check(all(r["cgroup"] == 7 and "pid" in r and "ret" in r for r in recs if r["kind"] == "event"),
              "events carry cgroup, pid, ret")
        ev3 = next(r for r in recs if r["kind"] == "event" and r["ts"] == 3)
        check(ev3["blocked"] is True and ev3["fault"] == "agent", "blocked event is an agent failure")
        check(next(r for r in recs if r.get("sibling_of"))["sibling_of"] == "abc", "sibling_of kept")
        check([r["fault"] for r in recs if r["kind"] == "infra"] == ["infra"], "infra fault is separate")
        check(next(r for r in recs if r.get("name") == "pause")["kind"] == "decision", "decisions share the stream")
        b = AuditTrail(Path(d), max_bytes=600, keep=0)
        b.event({"ts": 99, "cgroup": 7, "pid": 1, "syscall": "execve", "ret": 0})
        b.close()
        recs = list(read_trail(Path(d)))
        check(recs[-1]["seq"] == 16 and recs[-1]["run"] != recs[0]["run"],
              "a restart continues the sequence with a new run id")
        s = summarize(iter(recs))
        check(s["seq_gaps"] == 0 and len(s["runs"]) == 2 and s["blocked"] == 1, f"summary {s['runs']}")
        c = AuditTrail(Path(d) / "k", max_bytes=300, keep=2)
        for i in range(30):
            c.event({"ts": i, "cgroup": 1, "pid": 1, "syscall": "x", "ret": 0})
        c.close()
        check(len(trail_files(Path(d) / "k")) == 2, "keep=2 prunes old files")
    print("selftest:", "PASS" if not failures else f"{len(failures)} FAILED")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(selftest())
