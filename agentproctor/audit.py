"""Audit trail: every record the monitor sees, and every decision it takes, as JSONL.

One stream, in a directory, in files named `audit-000001.jsonl`, `audit-000002.jsonl`, ...
Each line has the same header:

  seq    monotonic sequence number; it continues across rotation and across restarts
  wall   UTC wall-clock time the line was written
  run    random id of the process that wrote it (a new id after a restart)
  prev   lowercase hex SHA-256 of the previous line's exact bytes (without its newline);
         "0" * 64 on the very first line. The chain runs across rotation and restarts.
  kind   "event"    a sensor record the monitor saw, kept whole in `rec` so it can be replayed
         "signal"   a detector hit on an event (`step` is the event's step)
         "decision" a monitor action: pause/freeze, approve, reject, stand_down, LLM verdict...
         "infra"    a problem of the setup, not of the agent: collector drops or restarts,
                    a container Docker would not freeze, an LLM service failure, a sensor fault
         "heartbeat" the collector's periodic liveness record
         "seal"     the last line of a clean shutdown (record count, last seq)
  fault  "agent"  the agent's own call failed (event with ret < 0, blocked ones included)
         "infra"  the evidence is incomplete or the monitor could not act
         "none"   everything else

An event line also repeats the fields people filter on (cgroup, pid, ts, ret, blocked,
sibling_of, syscall). Files are created 0600 in a 0700 directory and, when the process may
(CAP_LINUX_IMMUTABLE), marked append-only. `verify_chain` checks the hash chain from the
raw bytes on disk. Standard library only.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import secrets
import struct
import threading
from pathlib import Path
from typing import Iterator, Optional

DEFAULT_MAX_BYTES = 16 * 1024 * 1024
GENESIS = "0" * 64
_NAME = re.compile(r"^audit-(\d{6})\.jsonl$")
_RESERVED = {"seq", "wall", "run", "kind", "fault", "name", "rec", "prev"}

# Logger events that describe a failure of the setup rather than a verdict on the agent.
INFRA_EVENTS = {"container_gone", "terminated", "llm_fallback", "sibling_unresolved",
                "collector_drops", "collector_restart", "collector_exit", "collector_malformed",
                "sensor_link_detached", "sensor_program_missing", "sensor_program_stalled",
                "sensor_pin_removed", "sensor_map_tampered", "sensor_drops", "sensor_adopted",
                "sensor_stats_unavailable", "sensor_lost", "sensor_recovered"}

FS_APPEND_FL = 0x20
_IOC_READ, _IOC_WRITE = 2, 1


def _ioc(direction: int, nr: int) -> int:
    return (direction << 30) | (struct.calcsize("l") << 16) | (ord("f") << 8) | nr


FS_IOC_GETFLAGS = _ioc(_IOC_READ, 1)
FS_IOC_SETFLAGS = _ioc(_IOC_WRITE, 2)


def _fs_flags(fd: int, set_flag: Optional[bool]) -> Optional[bool]:
    """Best effort: set (True) or clear (False) the append-only flag on `fd`, or only read it
    (None). Returns whether the flag is now set, or None when the filesystem or process
    cannot do it."""
    try:
        import array
        import fcntl
        buf = array.array("i", [0])
        fcntl.ioctl(fd, FS_IOC_GETFLAGS, buf, True)
        flags = buf[0]
        if set_flag is not None:
            want = (flags | FS_APPEND_FL) if set_flag else (flags & ~FS_APPEND_FL)
            if want != flags:
                buf[0] = want
                fcntl.ioctl(fd, FS_IOC_SETFLAGS, buf, True)
                flags = want
        return bool(flags & FS_APPEND_FL)
    except (OSError, ImportError, AttributeError, ValueError):
        return None


def _clear_append(path: Path) -> None:
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        _fs_flags(fd, False)
    finally:
        os.close(fd)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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
    def __init__(self, directory: Path, max_bytes: int = DEFAULT_MAX_BYTES, keep: int = 0,
                 append_only: bool = True):
        """`max_bytes` is the size at which a file is closed and the next one started.
        `keep` is how many files to retain (0 keeps all); older ones are deleted.
        `append_only` tries to mark each file append-only (needs CAP_LINUX_IMMUTABLE);
        `self.append_only` says whether that worked on the current file."""
        self.dir = Path(directory)
        created = not self.dir.exists()
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if created:
            os.chmod(self.dir, 0o700)
        self.max_bytes = max(1, max_bytes)
        self.keep = keep
        self.run = secrets.token_hex(4)
        self._lock = threading.RLock()
        self._fh = None
        self._size = 0
        self._index = 0
        self._written = 0
        self._want_append = append_only
        self.append_only = False
        self._last = GENESIS  # hash of the last line on disk
        self.seq = 0
        self._resume()

    def _open(self, path: Path):
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        self.append_only = bool(self._want_append and _fs_flags(fd, True))
        return os.fdopen(fd, "ab")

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
        for f in reversed(files[-2:]):
            lines = [x for x in f.read_bytes().split(b"\n") if x]
            if lines:
                self._last = _sha(lines[-1])
                break
        self._size = last.stat().st_size
        self._fh = self._open(last)
        if self._size and last.read_bytes()[-1:] != b"\n":  # torn tail: close the line off
            self._fh.write(b"\n")
            self._fh.flush()
            self._size += 1

    def _rotate(self) -> None:
        if self._fh:
            self._fh.close()
        self._index += 1
        self._fh = self._open(self.dir / f"audit-{self._index:06d}.jsonl")
        self._size = 0
        if self.keep > 0:
            for old in trail_files(self.dir)[:-self.keep]:
                _clear_append(old)
                old.unlink()

    def _write(self, kind: str, fault: str, durable: bool, **fields) -> int:
        with self._lock:
            self.seq += 1
            wall = datetime.datetime.now(datetime.timezone.utc).isoformat()
            body = {k: v for k, v in fields.items() if k not in _RESERVED or k in ("name", "rec")}
            text = json.dumps({"seq": self.seq, "wall": wall, "run": self.run,
                               "kind": kind, "fault": fault, "prev": self._last, **body})
            data = text.encode()
            if self._fh is None or (self._size and self._size + len(data) + 1 > self.max_bytes):
                self._rotate()
            self._fh.write(data + b"\n")
            self._fh.flush()
            if durable:
                os.fsync(self._fh.fileno())
            self._size += len(data) + 1
            self._last = _sha(data)
            self._written += 1
            return self.seq

    def ensure_open(self) -> None:
        """Create the current file now, so `append_only` is known before the first record."""
        with self._lock:
            if self._fh is None:
                self._rotate()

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

    def heartbeat(self, **fields) -> int:
        """The collector's liveness record. Its own `seq` and `ts` are kept as hb_seq and
        sensor_ts, since the trail's header owns those names."""
        for old, new in (("seq", "hb_seq"), ("ts", "sensor_ts")):
            if old in fields:
                fields[new] = fields.pop(old)
        fields.pop("sensor", None)
        return self._write("heartbeat", "none", False, name="heartbeat", **fields)

    def close(self) -> None:
        """Write the seal (a clean end, as opposed to a crash or a cut tail) and close."""
        with self._lock:
            if self._fh:
                self._write("seal", "none", True, name="seal",
                            records=self._written, last_seq=self.seq)
                self._fh.close()
                self._fh = None


def _entries(path: Path):
    """Raw lines of a trail as (file name, 1-based line number, bytes, torn); `torn` marks
    a last line with no newline."""
    for f in trail_files(path):
        data = f.read_bytes()
        parts = data.split(b"\n")
        for i, raw in enumerate(parts):
            if raw:
                yield f.name, i + 1, raw, (i == len(parts) - 1)


def verify_chain(path: Path) -> dict:
    """Check the hash chain of a trail from the raw bytes on disk.

    Returns a dict: `ok` (True, False, or None for a legacy trail with no chain), `lines`,
    `sealed` (the last line is a seal), `anchored_seq` (set when the first retained line
    points at older, pruned lines), `legacy`, `first_break` ({file, line, seq, reason} of
    the first line that cannot be trusted, else None), `breaks`, `warnings` and `head` (the
    hash of the last line: keep a copy elsewhere to detect a rewritten directory)."""
    entries = []  # (file, lineno, hash, seq, prev, kind)
    warnings: list[str] = []
    legacy_lines = 0
    for fname, lineno, raw, torn in _entries(path):
        try:
            rec = json.loads(raw)
            if not isinstance(rec, dict):
                raise ValueError
        except ValueError:
            if torn:
                warnings.append("torn last line (crash while writing)")
                continue
            rec = None
        entries.append((fname, lineno, _sha(raw), rec.get("seq") if rec else None,
                        rec.get("prev") if rec else None, rec.get("kind") if rec else None,
                        rec is None))
    all_seqs = {e[3] for e in entries if isinstance(e[3], int)}
    res = {"ok": True, "lines": len(entries), "sealed": False, "anchored_seq": None,
           "legacy": False, "first_break": None, "breaks": 0, "warnings": warnings,
           "head": entries[-1][2] if entries else GENESIS}

    def brk(e, reason):
        res["breaks"] += 1
        res["ok"] = False
        if res["first_break"] is None:
            res["first_break"] = {"file": e[0], "line": e[1], "seq": e[3], "reason": reason}

    chained = False
    prev_e = None
    for e in entries:
        fname, lineno, _, seq, prev, kind, bad = e
        if bad:
            brk(e, "unparsable line")
        elif prev is None:
            if chained:
                brk(e, "prev missing")
            else:
                legacy_lines += 1
        elif prev_e is None:
            chained = True
            if prev != GENESIS:
                res["anchored_seq"] = seq
        else:
            chained = True
            if prev != prev_e[2]:
                pseq = prev_e[3]
                if not isinstance(seq, int) or not isinstance(pseq, int) or seq == pseq + 1:
                    brk(prev_e, "line edited")
                elif seq > pseq + 1:
                    missing = range(pseq + 1, seq)
                    if all(m in all_seqs for m in missing):
                        brk(e, "line reordered")
                    else:
                        brk(e, f"line(s) deleted: seq {pseq + 1}..{seq - 1} missing")
                else:
                    brk(e, "line reordered")
        prev_e = e
    res["legacy"] = bool(entries) and not chained
    if res["legacy"]:
        res["ok"] = None
    res["sealed"] = bool(entries) and entries[-1][5] == "seal" and res["ok"] is not False
    if entries and entries[-1][5] != "seal":
        warnings.append("unsealed: crash or truncated tail")
    if legacy_lines and not res["legacy"]:
        warnings.append(f"{legacy_lines} legacy line(s) without a hash chain")
    return res


def summarize(records: Iterator[dict]) -> dict:
    """Counts for a trail, plus the integrity facts a reader needs before trusting it."""
    out = {"records": 0, "events": 0, "signals": 0, "decisions": 0, "infra": 0,
           "heartbeats": 0, "agent_failures": 0, "blocked": 0, "runs": [], "seq_gaps": 0,
           "infra_names": {}}
    last = None
    for r in records:
        out["records"] += 1
        kind = r.get("kind")
        key = {"event": "events", "signal": "signals", "decision": "decisions",
               "infra": "infra", "heartbeat": "heartbeats"}.get(kind)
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
        a = AuditTrail(Path(d), max_bytes=600, keep=0, append_only=False)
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
        check([r["seq"] for r in recs] == list(range(1, 17)), "seq is 1..16 across files (seal included)")
        check(all(r["cgroup"] == 7 and "pid" in r and "ret" in r for r in recs if r["kind"] == "event"),
              "events carry cgroup, pid, ret")
        ev3 = next(r for r in recs if r["kind"] == "event" and r["ts"] == 3)
        check(ev3["blocked"] is True and ev3["fault"] == "agent", "blocked event is an agent failure")
        check(next(r for r in recs if r.get("sibling_of"))["sibling_of"] == "abc", "sibling_of kept")
        check([r["fault"] for r in recs if r["kind"] == "infra"] == ["infra"], "infra fault is separate")
        check(next(r for r in recs if r.get("name") == "pause")["kind"] == "decision", "decisions share the stream")
        check(recs[-1]["kind"] == "seal" and recs[-1]["last_seq"] == 15, "close writes a seal")
        b = AuditTrail(Path(d), max_bytes=600, append_only=False)
        b.event({"ts": 99, "cgroup": 7, "pid": 1, "syscall": "execve", "ret": 0})
        b.close()
        recs = list(read_trail(Path(d)))
        last_event = [r for r in recs if r["kind"] == "event"][-1]
        check(last_event["seq"] == 17 and last_event["run"] != recs[0]["run"],
              "a restart continues the sequence with a new run id")
        check(verify_chain(Path(d))["ok"] is True, "the chain holds across rotation and restart")
        s = summarize(iter(recs))
        check(s["seq_gaps"] == 0 and len(s["runs"]) == 2 and s["blocked"] == 1, f"summary {s['runs']}")
        c = AuditTrail(Path(d) / "k", max_bytes=300, keep=2, append_only=False)
        for i in range(30):
            c.event({"ts": i, "cgroup": 1, "pid": 1, "syscall": "x", "ret": 0})
        c.close()
        check(len(trail_files(Path(d) / "k")) == 2, "keep=2 prunes old files")
        v = verify_chain(Path(d) / "k")
        check(v["ok"] is True and v["anchored_seq"] and v["sealed"],
              f"a pruned trail verifies from its anchor (seq {v['anchored_seq']})")
        check(oct((Path(d) / "k").stat().st_mode & 0o777) == "0o700"
              and all((f.stat().st_mode & 0o777) == 0o600 for f in trail_files(Path(d) / "k")),
              "directory 0700, files 0600")
        h = AuditTrail(Path(d) / "h", append_only=False)
        h.heartbeat(sensor="heartbeat", ts=5, seq=3, interval=2.0, restarts=0)
        h.close()
        hb = next(r for r in read_trail(Path(d) / "h") if r["kind"] == "heartbeat")
        check(hb["fault"] == "none" and hb["hb_seq"] == 3 and summarize(read_trail(Path(d) / "h"))["heartbeats"] == 1,
              "heartbeats are their own kind with fault none")

    def build(root: Path):
        t = AuditTrail(root, max_bytes=1000, append_only=False)
        for i in range(10):
            t.event({"ts": i, "cgroup": 7, "pid": i, "syscall": "x", "ret": 0})
        t.close()
        t = AuditTrail(root, max_bytes=1000, append_only=False)
        for i in range(6):
            t.event({"ts": 20 + i, "cgroup": 7, "pid": i, "syscall": "y", "ret": 0})
        t.close()
        return [(f, f.read_bytes().split(b"\n")[:-1]) for f in trail_files(root)]

    def rewrite(files):
        for f, lines in files:
            if lines:
                f.write_bytes(b"\n".join(lines) + b"\n")
            elif f.exists():
                f.unlink()

    def case(label, mutate, expect_ok, reason, where=None, sealed=None, warn=None):
        with tempfile.TemporaryDirectory() as dd:
            files = build(Path(dd))
            where = where(files) if callable(where) else where
            mutate(files)
            rewrite(files)
            r = verify_chain(Path(dd))
            fb = r["first_break"]
            good = r["ok"] is expect_ok
            if reason:
                good = good and fb is not None and fb["reason"].startswith(reason)
                if where:
                    good = good and (fb["file"], fb["line"]) == where
            if sealed is not None:
                good = good and r["sealed"] is sealed
            if warn:
                good = good and any(warn in w for w in r["warnings"])
            check(good, f"{label}: ok={r['ok']} first_break={fb} sealed={r['sealed']}")

    with tempfile.TemporaryDirectory() as dd:
        files = build(Path(dd))
        r = verify_chain(Path(dd))
        check(len(files) >= 3 and r["ok"] is True and r["sealed"] and r["lines"] == 18,
              f"intact chain: {len(files)} files, {r['lines']} lines, sealed")

    def delete_line(files):
        f, lines = files[1]
        del lines[len(lines) // 2 - 1]

    def edit_line(files):
        f, lines = files[1]
        i = len(lines) // 2 - 1
        lines[i] = lines[i].replace(b'"wall": "', b'"wall": "X')

    def swap_lines(files):
        f, lines = files[1]
        i = len(lines) // 2 - 1
        lines[i], lines[i + 1] = lines[i + 1], lines[i]

    def edit_last_before_seal(files):
        f, lines = files[-1]
        lines[-2] = lines[-2].replace(b'"wall": "', b'"wall": "X')

    def drop_middle_file(files):
        files[1] = (files[1][0], [])

    def truncate_tail(files):
        f, lines = files[-1]
        del lines[-1]

    def strip_prev(files):
        for i, (f, lines) in enumerate(files):
            files[i] = (f, [re.sub(rb', "prev": "[0-9a-f]{64}"', b"", x) for x in lines])

    case("deleted line", delete_line, False, "line(s) deleted: seq",
         lambda fs: (fs[1][0].name, len(fs[1][1]) // 2 - 1 + 1))
    case("edited line", edit_line, False, "line edited",
         lambda fs: (fs[1][0].name, len(fs[1][1]) // 2 - 1 + 1))
    case("reordered lines", swap_lines, False, "line reordered",
         lambda fs: (fs[1][0].name, len(fs[1][1]) // 2 - 1 + 1))
    case("edited last line before the seal", edit_last_before_seal, False, "line edited",
         lambda fs: (fs[-1][0].name, len(fs[-1][1]) - 1))
    case("deleted middle file", drop_middle_file, False, "line(s) deleted: seq",
         lambda fs: (fs[2][0].name, 1))
    case("truncated tail", truncate_tail, True, None, sealed=False, warn="unsealed")
    case("legacy trail without prev", strip_prev, None, None)
    with tempfile.TemporaryDirectory() as dd:
        files = build(Path(dd))
        strip_prev(files)
        rewrite(files)
        check(verify_chain(Path(dd))["legacy"] is True, "a trail with no prev is reported as legacy")
    print("selftest:", "PASS" if not failures else f"{len(failures)} FAILED")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(selftest())
