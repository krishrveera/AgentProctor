"""Sensor health: heartbeats, faults, and what to do when the sensor goes blind.

The collector prints two kinds of health record on stdout next to the syscall records:

  {"sensor":"heartbeat","ts":..,"seq":N,"interval":2.0,"restarts":R,"drops":{...},"prog_runs":X}
  {"sensor":"fault","ts":..,"fault":"infra","kind":K,"detail":"text"}

`SensorWatch.on_record` takes them before the detector sees anything. Heartbeats go to the
audit trail (kind "heartbeat"); faults go there as infra records named `sensor_<kind>`.
The sensor is LOST when a link is detached, a program is missing or stalled, the collector
process exits, or no heartbeat arrives within the timeout. That is raised once per outage:
with fail_mode "closed" the container is frozen (a human decides when to unfreeze, never the
watcher), with "open" the loss is only reported. A lost sensor recovers on the next heartbeat
when the cause was silence, or on an "adopted" fault (a restarted collector re-attached) when
the cause was a fault or an exit.

  python3 -m agentproctor.sensor --selftest
"""
from __future__ import annotations

import threading
import time
from typing import Callable, Optional

from .audit import INFRA_EVENTS

LOST_KINDS = {"link_detached", "program_missing", "program_stalled"}
MIN_TIMEOUT = 6.0
POLL = 1.0


class SensorWatch:
    def __init__(self, audit, container: str, pause_action: Callable[[str], bool],
                 fail_mode: str = "open", timeout: Optional[float] = None,
                 clock: Callable[[], float] = time.monotonic,
                 log: Optional[Callable[..., object]] = None, require: bool = False):
        """`log(event, human="", **fields)` is JsonlLogger.emit; without one, events go
        straight to `audit`. `timeout` None means max(3 x the last heartbeat interval, 6s).
        `require` arms the watchdog at start() instead of at the first heartbeat."""
        if fail_mode not in ("open", "closed"):
            raise ValueError("fail_mode must be 'open' or 'closed'")
        self.audit = audit
        self.container = container
        self.pause_action = pause_action
        self.fail_mode = fail_mode
        self.timeout = timeout or None
        self.clock = clock
        self.require = require
        self._log = log or self._to_audit
        self._lock = threading.Lock()
        self._last_hb: Optional[float] = None
        self._interval = 2.0
        self._lost: Optional[str] = None  # reason of the current outage, or None
        self._silence_outage = False
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()

    def _to_audit(self, event: str, human: str = "", **fields) -> None:
        if self.audit:
            self.audit.log(event, **({"human": human} if human else {}), **fields)

    @property
    def lost(self) -> bool:
        return self._lost is not None

    def effective_timeout(self) -> float:
        return self.timeout if self.timeout else max(3 * self._interval, MIN_TIMEOUT)

    def on_record(self, rec: dict) -> None:
        kind = rec.get("sensor")
        if kind == "heartbeat":
            self._on_heartbeat(rec)
        elif kind == "fault":
            self._on_fault(rec)
        else:
            self._log("collector_malformed", f"unknown sensor record {kind!r}", line=str(rec)[:200])

    def _on_heartbeat(self, rec: dict) -> None:
        interval = rec.get("interval")
        with self._lock:
            self._last_hb = self.clock()
            if isinstance(interval, (int, float)) and interval > 0:
                self._interval = float(interval)
            recovered = self._lost is not None and self._silence_outage
            if recovered:
                self._lost = None
                self._silence_outage = False
        if self.audit:
            self.audit.heartbeat(**rec)
        if recovered:
            self._log("sensor_recovered", "heartbeats resumed", ok=True,
                      container=self.container, frozen_by_watch=self.fail_mode == "closed")

    def _on_fault(self, rec: dict) -> None:
        kind = str(rec.get("kind"))
        name = "sensor_" + kind
        if name not in INFRA_EVENTS:
            name = "sensor_unknown_fault"
        detail = rec.get("detail")
        self._log(name, f"{kind}: {detail}" if detail else kind, fault_kind=kind, detail=detail,
                  fault_class=rec.get("fault"), sensor_ts=rec.get("ts"))
        if kind in LOST_KINDS:
            self._raise_lost(f"sensor fault: {kind}", silence=False)
        elif kind == "adopted":
            with self._lock:
                recovered = self._lost is not None and not self._silence_outage
                if recovered:
                    self._lost = None
            if recovered:
                self._log("sensor_recovered", "a restarted collector re-adopted its programs",
                          ok=True, container=self.container,
                          frozen_by_watch=self.fail_mode == "closed")

    def notify_collector_exit(self, returncode) -> None:
        self._raise_lost(f"collector exited (returncode {returncode})", silence=False)

    def _raise_lost(self, reason: str, silence: bool) -> None:
        with self._lock:
            if self._lost is not None:
                return
            self._lost = reason
            self._silence_outage = silence
        self._log("sensor_lost", reason, reason=reason, container=self.container,
                  fail_mode=self.fail_mode)
        if self.fail_mode == "closed":
            try:
                ok = bool(self.pause_action(self.container))
            except Exception as exc:  # a failed freeze must still be on the record
                ok = False
                reason = f"{reason}; freeze raised {exc!r}"
            self._log("fail_closed_freeze", f"sensor lost, froze {self.container}" if ok
                      else f"sensor lost, could NOT freeze {self.container}",
                      ok=ok, container=self.container, reason=reason)
        else:
            self._log("fail_open_report", "sensor lost; fail-open, the container keeps running",
                      container=self.container, reason=reason)

    def check(self) -> None:
        """One watchdog tick: raise sensor lost when the heartbeats have stopped."""
        with self._lock:
            last = self._last_hb
            due = last is not None and self.clock() - last > self.effective_timeout()
            silence = self.clock() - last if last is not None else 0.0
        if due:
            self._raise_lost(f"no heartbeat for {silence:.1f}s (timeout "
                             f"{self.effective_timeout():.1f}s)", silence=True)

    def start(self) -> None:
        if self.require:
            with self._lock:
                if self._last_hb is None:
                    self._last_hb = self.clock()
        if self._thread:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="sensor-watchdog", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.wait(POLL):
            self.check()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=3)
            self._thread = None


def selftest() -> int:
    import tempfile
    from pathlib import Path

    from .audit import AuditTrail, read_trail

    failures = []

    def check(ok: bool, what: str) -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {what}")
        if not ok:
            failures.append(what)

    class Clock:
        t = 100.0

        def __call__(self):
            return self.t

    def make(d, mode, **kw):
        audit = AuditTrail(Path(d), append_only=False)
        clock, frozen = Clock(), []
        log = lambda event, human="", **f: audit.log(event, **f)  # noqa: E731
        w = SensorWatch(audit, "ctr", lambda c: frozen.append(c) or True, mode,
                        clock=clock, log=log, **kw)
        return w, audit, clock, frozen

    hb = {"sensor": "heartbeat", "ts": 1, "seq": 1, "interval": 2.0, "restarts": 0,
          "drops": {"ringbuf_full": 0}, "prog_runs": 5}

    with tempfile.TemporaryDirectory() as d:
        w, audit, clock, frozen = make(Path(d) / "a", "closed")
        w.on_record(hb)
        clock.t += 5
        w.check()
        check(not w.lost and not frozen, "within the timeout nothing happens")
        clock.t += 2
        w.check()
        w.check()
        check(w.lost and frozen == ["ctr"], "silence raises sensor lost once and freezes once (closed)")
        clock.t += 1
        w.on_record(dict(hb, seq=2))
        check(not w.lost and frozen == ["ctr"], "heartbeats resuming recover without unfreezing")
        clock.t += 20
        w.check()
        check(frozen == ["ctr", "ctr"], "a second outage is a new loss")
        audit.close()
        recs = list(read_trail(Path(d) / "a"))
        names = [r.get("name") for r in recs]
        check(names.count("sensor_lost") == 2 and names.count("sensor_recovered") == 1
              and names.count("fail_closed_freeze") == 2, f"closed-mode log: {names}")
        h = [r for r in recs if r["kind"] == "heartbeat"]
        check(len(h) == 2 and all(r["fault"] == "none" for r in h), "heartbeats land with fault none")

        w, audit, clock, frozen = make(Path(d) / "b", "open")
        w.on_record(hb)
        clock.t += 7
        w.check()
        check(w.lost and not frozen, "open mode reports but does not freeze")
        audit.close()
        names = [r.get("name") for r in read_trail(Path(d) / "b")]
        check("fail_open_report" in names and "fail_closed_freeze" not in names, "fail_open_report logged")

        w, audit, clock, frozen = make(Path(d) / "c", "closed")
        w.on_record({"sensor": "fault", "ts": 1, "fault": "infra", "kind": "drops", "detail": "x"})
        check(not w.lost, "a drops fault is only reported")
        w.on_record({"sensor": "fault", "ts": 2, "fault": "infra", "kind": "link_detached",
                     "detail": "sys_enter link gone"})
        check(w.lost and frozen == ["ctr"], "link_detached is lost at once")
        w.on_record(hb)
        check(w.lost, "heartbeats do not clear a fault loss")
        w.on_record({"sensor": "fault", "ts": 3, "fault": "infra", "kind": "adopted", "detail": "ok"})
        check(not w.lost, "an adopted fault clears it")
        audit.close()
        recs = list(read_trail(Path(d) / "c"))
        f = [r for r in recs if str(r.get("name", "")).startswith("sensor_") and r["kind"] == "infra"]
        check({r["name"] for r in f} >= {"sensor_drops", "sensor_link_detached", "sensor_adopted",
                                         "sensor_lost", "sensor_recovered"}
              and all(r["fault"] == "infra" for r in f), "faults land as infra records")

        w, audit, clock, frozen = make(Path(d) / "e", "closed")
        w.notify_collector_exit(1)
        w.notify_collector_exit(1)
        check(w.lost and frozen == ["ctr"], "collector exit is lost, once")
        audit.close()

        w, audit, clock, frozen = make(Path(d) / "r", "closed", require=True)
        w.start()
        clock.t += 7
        w.check()
        w.stop()
        check(w.lost and frozen == ["ctr"], "--require-heartbeat: no first heartbeat is lost")
        audit.close()

        w, audit, clock, frozen = make(Path(d) / "t", "closed", timeout=1.5)
        w.on_record(hb)
        clock.t += 2
        w.check()
        check(frozen == ["ctr"], "an explicit timeout is honored")
        audit.close()
    print("selftest:", "PASS" if not failures else f"{len(failures)} FAILED")
    return 1 if failures else 0


if __name__ == "__main__":
    import sys
    raise SystemExit(selftest() if "--selftest" in sys.argv[1:] else
                     print("usage: python3 -m agentproctor.sensor --selftest") or 2)
