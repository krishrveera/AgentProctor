"""Follow the containers an agent creates through the Docker socket.

A container started by `docker run` inside the agent's container is created by dockerd
and containerd, not by the agent, and it lives in its own cgroup. The collector's process
ancestry cannot link it to the agent, and cgroup-scoped filtering misses it. This module
closes that gap with the one signal that does link them: the agent connected to the Docker
socket, and a container started right afterwards.

  agent connects to docker.sock  ->  window opens (`window_s`)
  `docker events` reports a container start inside the window
  -> resolve its cgroup id, add it to the collector's `sibling_cgroups` BPF map
     (pinned by `collect --siblings-map PATH`, updated here with bpftool)
  -> from then on the collector reports that container's events, and `tag` marks them
     "sibling_of": <agent container id>.

Siblings are capped (`max_siblings`) and expire (`ttl_s`). The expiry is also written to
the BPF map, so the kernel stops watching an expired sibling even if this process dies.
A container that merely starts during the window is indistinguishable from one the agent
made, so the window is kept short.

Standalone use, as a filter between the collector and anything that reads its JSONL:

    sudo ./collector/collect --enforce --siblings-map /sys/fs/bpf/ap_siblings $CG \\
      | python3 -m agentproctor.siblings --container <full id> \\
            --siblings-map /sys/fs/bpf/ap_siblings > /tmp/ap.jsonl

`python3 -m agentproctor.siblings --selftest` checks the logic offline (no Docker, no BPF).
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import threading
import time
from typing import Callable, Iterable, Iterator, Optional, Protocol

DEFAULT_MAX_SIBLINGS = 8
DEFAULT_TTL_S = 900.0
DEFAULT_WINDOW_S = 10.0
START_GRACE_S = 1.0   # how long a start event waits for the connect record that explains it


class SiblingMap(Protocol):
    """The collector's `sibling_cgroups` map: cgroup id -> expiry (CLOCK_MONOTONIC ns)."""

    def set(self, cgroup: int, expires_ns: int) -> bool: ...
    def delete(self, cgroup: int) -> bool: ...


def _hex(n: int) -> list[str]:
    return [f"{b:02x}" for b in n.to_bytes(8, sys.byteorder)]


class BpftoolMap:
    """Updates a pinned BPF map through `bpftool` (needs root, like the collector)."""

    def __init__(self, path: str):
        self.path = path

    def _run(self, *args: str) -> bool:
        try:
            r = subprocess.run(["bpftool", "map", *args], capture_output=True, text=True)
        except OSError:
            return False
        if r.returncode != 0 and (args[0] != "delete" or os.path.exists(self.path)):
            print(f"bpftool map {args[0]} failed: {r.stderr.strip()}", file=sys.stderr, flush=True)
        return r.returncode == 0

    def set(self, cgroup: int, expires_ns: int) -> bool:
        return self._run("update", "pinned", self.path, "key", "hex", *_hex(cgroup),
                         "value", "hex", *_hex(expires_ns))

    def delete(self, cgroup: int) -> bool:
        return self._run("delete", "pinned", self.path, "key", "hex", *_hex(cgroup))


class SiblingSet:
    """The cgroups currently linked to the agent: capped, expiring, mirrored into the map."""

    def __init__(self, backend: SiblingMap, max_siblings: int = DEFAULT_MAX_SIBLINGS,
                 ttl_s: float = DEFAULT_TTL_S,
                 clock_ns: Callable[[], int] = time.monotonic_ns):
        self.backend = backend
        self.max_siblings = max_siblings
        self.ttl_ns = int(ttl_s * 1e9)
        self.clock_ns = clock_ns
        self.items: dict[int, tuple[str, int]] = {}   # cgroup -> (container id, expires_ns)
        self._lock = threading.Lock()

    def add(self, container_id: str, cgroup: int) -> str:
        """'added', 'known', 'cap' (too many siblings) or 'map_failed'."""
        with self._lock:
            self._expire_locked()
            if cgroup in self.items:
                return "known"
            if len(self.items) >= self.max_siblings:
                return "cap"
            expires = self.clock_ns() + self.ttl_ns
            if not self.backend.set(cgroup, expires):
                return "map_failed"
            self.items[cgroup] = (container_id, expires)
            return "added"

    def _expire_locked(self) -> list[int]:
        now = self.clock_ns()
        gone = [cg for cg, (_, exp) in self.items.items() if exp <= now]
        for cg in gone:
            del self.items[cg]
            self.backend.delete(cg)
        return gone

    def expire(self) -> list[int]:
        with self._lock:
            return self._expire_locked()

    def container(self, cgroup: Optional[int]) -> Optional[str]:
        with self._lock:
            item = self.items.get(cgroup) if cgroup is not None else None
            return item[0] if item else None

    def known(self, container_id: str) -> bool:
        with self._lock:
            return any(cid == container_id for cid, _ in self.items.values())

    def clear(self) -> None:
        with self._lock:
            for cg in list(self.items):
                self.backend.delete(cg)
            self.items.clear()


def _is_docker_connect(rec: dict) -> bool:
    return (rec.get("syscall") == "connect" and "docker.sock" in (rec.get("dest") or "")
            and rec.get("ret") == 0 and not rec.get("blocked"))


class DockerFollower:
    """Links containers started shortly after a watched process used the Docker socket."""

    def __init__(self, agent_container: str, agent_cgroup: Optional[int],
                 siblings: SiblingSet, resolve_cgroup: Callable[[str], Optional[int]],
                 window_s: float = DEFAULT_WINDOW_S,
                 log: Optional[Callable[..., None]] = None,
                 clock: Callable[[], float] = time.monotonic):
        self.agent = agent_container
        self.agent_cgroup = agent_cgroup
        self.siblings = siblings
        self.resolve_cgroup = resolve_cgroup
        self.window_s = window_s
        self.log = log or (lambda *a, **k: None)
        self.clock = clock
        self._last_connect: Optional[float] = None
        self._lock = threading.Lock()

    def _watched(self, rec: dict) -> bool:
        cg = rec.get("cgroup")
        return (cg == self.agent_cgroup or self.siblings.container(cg) is not None
                or bool(rec.get("lineage_root")))

    def _recent(self) -> bool:
        with self._lock:
            return (self._last_connect is not None
                    and self.clock() - self._last_connect <= self.window_s)

    def on_start(self, container_id: str, grace_s: float = START_GRACE_S) -> str:
        """Called for each container start. Returns what was done with it."""
        if container_id == self.agent or self.siblings.known(container_id):
            return "ignored"
        deadline = self.clock() + grace_s
        while not self._recent():   # the connect record may still be in the pipe
            if self.clock() >= deadline:
                return "ignored"
            time.sleep(0.05)
        cgroup = None
        for _ in range(20):         # the cgroup directory can lag the start event
            cgroup = self.resolve_cgroup(container_id)
            if cgroup is not None:
                break
            time.sleep(0.1)
        if cgroup is None:
            self.log("sibling_unresolved", f"no cgroup for {container_id[:12]}",
                     container=container_id)
            return "unresolved"
        outcome = self.siblings.add(container_id, cgroup)
        self.log("sibling_" + outcome,
                 f"{container_id[:12]} cgroup={cgroup} (agent {self.agent[:12]})",
                 container=container_id, cgroup=cgroup, agent=self.agent)
        return outcome

    def tag(self, records: Iterable[dict]) -> Iterator[dict]:
        """Pass records through, marking sibling ones and noting Docker socket use."""
        for rec in records:
            self.siblings.expire()
            owner = self.siblings.container(rec.get("cgroup"))
            if owner is not None:
                rec["sibling_of"] = self.agent
                rec["sibling_container"] = owner
            if _is_docker_connect(rec) and self._watched(rec):
                with self._lock:
                    self._last_connect = self.clock()
            yield rec

    def watch_docker_events(self) -> subprocess.Popen:
        """Start `docker events` and feed container starts to on_start on threads."""
        proc = subprocess.Popen(
            ["docker", "events", "--filter", "type=container", "--filter", "event=start",
             "--format", "{{.Actor.ID}}"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)

        def pump():
            for line in proc.stdout:
                cid = line.strip()
                if cid:
                    threading.Thread(target=self.on_start, args=(cid,), daemon=True).start()
        threading.Thread(target=pump, daemon=True).start()
        return proc


def selftest() -> int:
    """Offline check of the linking logic with a fake clock, map and cgroup resolver."""
    class FakeMap:
        def __init__(self):
            self.data: dict[int, int] = {}

        def set(self, cg, exp):
            self.data[cg] = exp
            return True

        def delete(self, cg):
            return self.data.pop(cg, None) is not None

    now = [0.0]
    fake = FakeMap()
    sibs = SiblingSet(fake, max_siblings=2, ttl_s=100, clock_ns=lambda: int(now[0] * 1e9))
    f = DockerFollower("agent" * 12, 10, sibs, {"c1": 11, "c2": 12, "c3": 13}.get,
                       window_s=10, clock=lambda: now[0])
    connect = {"cgroup": 10, "syscall": "connect", "dest": "/var/run/docker.sock", "ret": 0}
    blocked = dict(connect, ret=-1, blocked=True)
    ok = True

    def check(name, cond):
        nonlocal ok
        ok &= bool(cond)
        print(("ok   " if cond else "FAIL ") + name)

    check("start with no connect is ignored", f.on_start("c1", grace_s=0) == "ignored")
    list(f.tag([blocked]))
    check("blocked connect opens no window", f.on_start("c1", grace_s=0) == "ignored")
    list(f.tag([{"cgroup": 99, "syscall": "connect", "dest": "/run/docker.sock", "ret": 0}]))
    check("connect from an unrelated cgroup opens no window",
          f.on_start("c1", grace_s=0) == "ignored")
    list(f.tag([connect]))
    check("start inside the window is added", f.on_start("c1", grace_s=0) == "added")
    check("map holds the cgroup", 11 in fake.data)
    out = list(f.tag([{"cgroup": 11, "syscall": "execve"}, {"cgroup": 77, "syscall": "execve"}]))
    check("sibling events are tagged", out[0].get("sibling_of") == "agent" * 12)
    check("other cgroups are not tagged", "sibling_of" not in out[1])
    check("same container twice is ignored", f.on_start("c1", grace_s=0) == "ignored")
    check("second sibling is added", f.on_start("c2", grace_s=0) == "added")
    check("cap is enforced", f.on_start("c3", grace_s=0) == "cap")
    now[0] = 11
    check("start after the window is ignored", f.on_start("c3", grace_s=0) == "ignored")
    now[0] = 101
    list(f.tag([{"cgroup": 11}]))
    check("siblings expire and leave the map", not sibs.items and not fake.data)
    return 0 if ok else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="agentproctor.siblings",
        description="Tag collector JSONL (stdin -> stdout) and link containers the agent "
                    "creates through the Docker socket.")
    ap.add_argument("--container", help="the agent container's full id")
    ap.add_argument("--cgroup-id", type=int, help="the agent's cgroup id (default: resolved)")
    ap.add_argument("--siblings-map", help="the pinned map made by `collect --siblings-map`")
    ap.add_argument("--max-siblings", type=int, default=DEFAULT_MAX_SIBLINGS)
    ap.add_argument("--ttl", type=float, default=DEFAULT_TTL_S,
                    help="seconds a sibling stays watched")
    ap.add_argument("--window", type=float, default=DEFAULT_WINDOW_S,
                    help="seconds after a Docker socket connect in which a started "
                         "container is linked")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)
    if args.selftest:
        return selftest()
    if not args.container or not args.siblings_map:
        ap.error("--container and --siblings-map are required")

    from .live import container_cgroup_id   # imported late: live imports this module
    agent_cg = args.cgroup_id or container_cgroup_id(args.container)
    sibs = SiblingSet(BpftoolMap(args.siblings_map), args.max_siblings, args.ttl)

    def log(event, human="", **fields):
        print(f"{event}: {human}", file=sys.stderr, flush=True)

    follower = DockerFollower(args.container, agent_cg, sibs, container_cgroup_id,
                              args.window, log)
    events = follower.watch_docker_events()
    try:
        for line in sys.stdin:
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                print(line.rstrip(), file=sys.stderr, flush=True)   # e.g. collector-ready
                continue
            for out in follower.tag([rec]):
                print(json.dumps(out), flush=True)
    finally:
        events.terminate()
        sibs.clear()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
