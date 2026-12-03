"""Follow the containers an agent creates through the Docker socket.

A container started by `docker run` inside the agent's container is created by dockerd
and containerd, not by the agent, and it lives in its own cgroup. The collector's process
ancestry cannot link it to the agent, and cgroup-scoped filtering misses it. This module
closes that gap in three steps.

1. Attribution. `docker events` reports each container `create` with a wall-clock time.
   The collector reports every connect to the Docker socket: the agent's own (watched) and,
   with `collect --docker-clients`, other clients' (lineage_root 0). The latest connect before
   the create, within `window_s`, is taken to have made the API call. The container is linked
   only if that connect was the agent's (or a linked sibling's). A container created by
   something else, even in the same window, is not linked. The Docker API does not name the
   caller, so this is time correlation: a client that kept an older connection open and
   created a container without a new connect cannot be attributed, and is not linked.
2. Early link. The decision is made at the create event. The cgroup directory appears when
   the container is started, so this module waits for it and writes its id into the
   collector's `sibling_cgroups` map (pinned by `collect --siblings-map PATH`, updated with
   bpftool) at once, before the entrypoint has run.
3. Seeding. Processes already in the cgroup, and their descendants, are written into the
   collector's `procs` map (pinned at PATH_procs), so they carry a lineage_root.

Siblings are capped (`max_siblings`) and expire (`ttl_s`). The expiry is also written to
the BPF map, so the kernel stops watching an expired sibling even if this process dies.
Events of linked containers are tagged "sibling_of": <agent container id>.

Standalone use, as a filter between the collector and anything that reads its JSONL:

    sudo ./collector/collect --enforce --docker-clients --siblings-map /sys/fs/bpf/ap_siblings $CG \\
      | python3 -m agentproctor.siblings --container <full id> \\
            --siblings-map /sys/fs/bpf/ap_siblings > /tmp/ap.jsonl

`python3 -m agentproctor.siblings --selftest` checks the logic offline (no Docker, no BPF).
"""
from __future__ import annotations

import argparse
import glob
import collections
import json
import os
import struct
import subprocess
import sys
import threading
import time
from typing import Callable, Iterable, Iterator, Optional, Protocol

DEFAULT_MAX_SIBLINGS = 8
DEFAULT_TTL_S = 900.0
DEFAULT_WINDOW_S = 10.0
SETTLE_S = 0.05       # lets the connect records that explain a create reach this process
CGROUP_WAIT_S = 30.0  # how long to wait for an attributed container's cgroup to appear
EVIDENCE_KEEP = 256   # Docker socket connects remembered
MAX_SEEDS = 512
CGROUP_ROOT = "/sys/fs/cgroup"
HOST_DAEMONS = ("dockerd", "containerd", "systemd")   # never seeded when outside the cgroup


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


class BpftoolProcs:
    """Seeds the collector's `procs` map (pinned at PATH_procs) through `bpftool`."""

    def __init__(self, path: str):
        self.path = path

    def set(self, pid: int, ppid: int, root: int, cgroup: int, start_ts: int) -> bool:
        key = [f"{b:02x}" for b in struct.pack("=I", pid)]
        val = [f"{b:02x}" for b in struct.pack("=IIQQ", ppid, root, cgroup, start_ts)]
        try:
            r = subprocess.run(["bpftool", "map", "update", "pinned", self.path, "key", "hex",
                                *key, "value", "hex", *val], capture_output=True, text=True)
        except OSError:
            return False
        if r.returncode != 0:
            print(f"bpftool procs update failed: {r.stderr.strip()}", file=sys.stderr, flush=True)
        return r.returncode == 0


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


def find_cgroup(container_id: str, root: str = CGROUP_ROOT) -> Optional[tuple[int, str]]:
    """(cgroup id, directory) of a container, checking only the usual places so it is cheap
    enough to poll. The id is the directory's inode, which is what the collector reports."""
    for path in (f"{root}/system.slice/docker-{container_id}.scope",
                 f"{root}/docker/{container_id}"):
        try:
            return os.stat(path).st_ino, path
        except OSError:
            continue
    return None


def fast_cgroup_id(container_id: str) -> Optional[int]:
    found = find_cgroup(container_id)
    return found[0] if found else None


def _stat_fields(pid: int) -> Optional[tuple[str, int]]:
    """(comm, ppid) of a process, or None if it vanished."""
    try:
        with open(f"/proc/{pid}/stat") as f:
            stat = f.read()
        head, _, tail = stat.rpartition(")")
        return head.partition("(")[2], int(tail.split()[1])
    except (OSError, IndexError, ValueError):
        return None


def running_processes(cgroup_dir: str, proc_root: str = "/proc") -> list[tuple[int, int, int]]:
    """(pid, ppid, root) for the processes in a cgroup and their descendants. `root` is the
    cgroup member the process descends from (itself for a member). Descendants outside the
    cgroup are included, except host daemons."""
    try:
        with open(os.path.join(cgroup_dir, "cgroup.procs")) as f:
            members = [int(x) for x in f.read().split()]
    except (OSError, ValueError):
        return []
    children: dict[int, list[int]] = collections.defaultdict(list)
    for name in os.listdir(proc_root):
        if name.isdigit():
            fields = _stat_fields(int(name))
            if fields:
                children[fields[1]].append(int(name))
    out: list[tuple[int, int, int]] = []
    seen: set[int] = set()
    todo = [(pid, pid) for pid in members]
    while todo and len(out) < MAX_SEEDS:
        pid, root = todo.pop()
        if pid in seen:
            continue
        seen.add(pid)
        fields = _stat_fields(pid)
        if not fields:
            continue
        comm, ppid = fields
        if pid != root and comm in HOST_DAEMONS:
            continue
        out.append((pid, ppid, root))
        todo.extend((c, root) for c in children.get(pid, ()))
    return out


class DockerClients:
    """Recent connects to the Docker socket, used to decide who made a create call."""

    def __init__(self, window_s: float):
        self.window_ns = int(window_s * 1e9)
        self._items: collections.deque = collections.deque(maxlen=EVIDENCE_KEEP)
        self._lock = threading.Lock()

    def add(self, wall_ns: int, watched: bool, pid: Optional[int]) -> None:
        with self._lock:
            self._items.append((wall_ns, watched, pid))

    def attribute(self, create_ns: int) -> tuple[str, Optional[int]]:
        """('agent'|'other'|'none', pid): who made the latest connect before the create."""
        with self._lock:
            best = None
            for wall_ns, watched, pid in self._items:
                if create_ns - self.window_ns <= wall_ns <= create_ns:
                    if best is None or wall_ns > best[0]:
                        best = (wall_ns, watched, pid)
        if best is None:
            return "none", None
        return ("agent" if best[1] else "other"), best[2]


class DockerFollower:
    """Links containers that a watched process created through the Docker socket."""

    def __init__(self, agent_container: str, agent_cgroup: Optional[int],
                 siblings: SiblingSet, resolve_cgroup: Callable[[str], Optional[int]],
                 window_s: float = DEFAULT_WINDOW_S,
                 log: Optional[Callable[..., None]] = None,
                 settle_s: float = SETTLE_S,
                 cgroup_wait_s: float = CGROUP_WAIT_S,
                 seeder: Optional[Callable[[str, int], int]] = None,
                 clock_offset_ns: Optional[int] = None,
                 sleep: Callable[[float], None] = time.sleep):
        self.agent = agent_container
        self.agent_cgroup = agent_cgroup
        self.siblings = siblings
        self.resolve_cgroup = resolve_cgroup
        self.log = log or (lambda *a, **k: None)
        self.settle_s = settle_s
        self.cgroup_wait_s = cgroup_wait_s
        self.seeder = seeder
        self.sleep = sleep
        # collector timestamps are CLOCK_MONOTONIC; Docker's are wall clock
        self.offset_ns = (time.time_ns() - time.monotonic_ns()
                          if clock_offset_ns is None else clock_offset_ns)
        self.clients = DockerClients(window_s)
        self._seen: set[str] = set()
        self._lock = threading.Lock()

    def _watched(self, rec: dict) -> bool:
        cg = rec.get("cgroup")
        return (cg == self.agent_cgroup or self.siblings.container(cg) is not None
                or bool(rec.get("lineage_root")))

    def on_create(self, container_id: str, create_ns: int) -> str:
        """Called for each container create (wall-clock ns). Returns what was done with it:
        'added', 'known', 'cap', 'map_failed', 'unresolved', or 'rejected:<why>'."""
        with self._lock:
            if container_id == self.agent or container_id in self._seen:
                return "ignored"
            self._seen.add(container_id)
        self.sleep(self.settle_s)
        who, pid = self.clients.attribute(create_ns)
        if who != "agent":
            why = "no_docker_connect" if who == "none" else "other_client"
            self.log("sibling_rejected", f"{container_id[:12]}: {why}", container=container_id)
            return "rejected:" + why
        waited, cgroup = 0.0, None
        while cgroup is None:
            cgroup = self.resolve_cgroup(container_id)
            if cgroup is not None:
                break
            if waited >= self.cgroup_wait_s:
                self.log("sibling_unresolved", f"no cgroup for {container_id[:12]}",
                         container=container_id)
                return "unresolved"
            step = 0.002 if waited < 2 else 0.05   # the entrypoint runs soon after it appears
            self.sleep(step)
            waited += step
        outcome = self.siblings.add(container_id, cgroup)
        seeded = 0
        if outcome == "added" and self.seeder:
            seeded = self.seeder(container_id, cgroup)
        self.log("sibling_" + outcome,
                 f"{container_id[:12]} cgroup={cgroup} (agent {self.agent[:12]}, "
                 f"connect pid {pid}, seeded {seeded})",
                 container=container_id, cgroup=cgroup, agent=self.agent)
        return outcome

    def tag(self, records: Iterable[dict]) -> Iterator[dict]:
        """Pass records through, marking sibling ones and noting Docker socket connects.
        Connects from unwatched processes are evidence only and are not passed on."""
        for rec in records:
            self.siblings.expire()
            owner = self.siblings.container(rec.get("cgroup"))
            watched = self._watched(rec)
            if _is_docker_connect(rec):
                self.clients.add(rec.get("ts", 0) + self.offset_ns, watched, rec.get("pid"))
                if not watched:
                    continue
            if owner is not None:
                rec["sibling_of"] = self.agent
                rec["sibling_container"] = owner
            yield rec

    def watch_docker_events(self) -> subprocess.Popen:
        """Start `docker events` and feed container creates to on_create on threads."""
        proc = subprocess.Popen(
            ["docker", "events", "--filter", "type=container", "--filter", "event=create",
             "--format", "{{json .}}"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True)

        def pump():
            for line in proc.stdout:
                try:
                    ev = json.loads(line)
                    cid = ev["Actor"]["ID"]
                    create_ns = int(ev["timeNano"])
                except (ValueError, KeyError, TypeError):
                    continue
                threading.Thread(target=self.on_create, args=(cid, create_ns),
                                 daemon=True).start()
        threading.Thread(target=pump, daemon=True).start()
        return proc


def make_seeder(procs: "BpftoolProcs", root: str = CGROUP_ROOT) -> Callable[[str, int], int]:
    """A seeder that writes a new sibling's running processes into the `procs` map."""
    def seed(container_id: str, cgroup: int) -> int:
        found = find_cgroup(container_id, root)
        if not found:
            return 0
        now = time.monotonic_ns()
        return sum(procs.set(pid, ppid, r, cgroup, now)
                   for pid, ppid, r in running_processes(found[1]))
    return seed


def selftest() -> int:
    """Offline check of the linking logic with a fake map and cgroup resolver."""
    class FakeMap:
        def __init__(self):
            self.data: dict[int, int] = {}

        def set(self, cg, exp):
            self.data[cg] = exp
            return True

        def delete(self, cg):
            return self.data.pop(cg, None) is not None

    ok = True

    def check(name, cond):
        nonlocal ok
        ok &= bool(cond)
        print(("ok   " if cond else "FAIL ") + name)

    me = _stat_fields(os.getpid())
    check("/proc stat parsing", me is not None and me[1] == os.getppid())

    now = [0.0]
    fake = FakeMap()
    sibs = SiblingSet(fake, max_siblings=2, ttl_s=100, clock_ns=lambda: int(now[0] * 1e9))
    seeded = []
    f = DockerFollower("agent" * 12, 10, sibs, {"c1": 11, "c2": 12, "c3": 13, "c5": 15}.get,
                       window_s=10, settle_s=0, cgroup_wait_s=0,
                       seeder=lambda cid, cg: seeded.append(cid) or 1,
                       clock_offset_ns=0, sleep=lambda s: None)
    S = int(1e9)

    def connect(sec, cgroup=10, lineage=7, pid=100):
        return {"ts": int(sec * S), "cgroup": cgroup, "pid": pid, "syscall": "connect",
                "dest": "/var/run/docker.sock", "ret": 0, "lineage_root": lineage}

    check("create with no connect is rejected",
          f.on_create("c9", 5 * S) == "rejected:no_docker_connect")
    list(f.tag([connect(20, cgroup=10)]))
    check("a connect after the create does not explain it",
          f.on_create("c0", 19 * S) == "rejected:no_docker_connect")
    out = list(f.tag([connect(20, cgroup=10), connect(30, cgroup=99, lineage=0, pid=5)]))
    check("unwatched Docker connects are evidence only, not passed on", len(out) == 1)
    check("create after the agent's connect is linked", f.on_create("c1", 20.5 * S) == "added")
    check("map holds the cgroup", 11 in fake.data)
    check("running processes are seeded", seeded == ["c1"])
    check("a create after another client's later connect is not linked",
          f.on_create("c2", 30.2 * S) == "rejected:other_client")
    check("it is not in the map", 12 not in fake.data)
    list(f.tag([connect(40, cgroup=10), connect(40.1, cgroup=99, lineage=0, pid=5)]))
    check("same-window foreign create is not linked",
          f.on_create("c3", 40.2 * S) == "rejected:other_client")
    list(f.tag([connect(50, cgroup=10), connect(50.1, cgroup=11, lineage=0, pid=9)]))
    check("a sibling's own connect also counts as the agent's",
          f.on_create("c5", 50.2 * S) == "added")
    check("a connect older than the window explains nothing",
          f.on_create("c6", 70 * S) == "rejected:no_docker_connect")
    check("same container twice is ignored", f.on_create("c1", 20.5 * S) == "ignored")
    out = list(f.tag([{"cgroup": 11, "syscall": "execve"}, {"cgroup": 77, "syscall": "execve"}]))
    check("sibling events are tagged", out[0].get("sibling_of") == "agent" * 12)
    check("other cgroups are not tagged", "sibling_of" not in out[1])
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
                    help="how far back from a container create a Docker socket "
                         "connect can explain it")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)
    if args.selftest:
        return selftest()
    if not args.container or not args.siblings_map:
        ap.error("--container and --siblings-map are required")

    from .live import container_cgroup_id   # imported late: live imports this module
    agent_cg = args.cgroup_id or container_cgroup_id(args.container)
    sibs = SiblingSet(BpftoolMap(args.siblings_map), args.max_siblings, args.ttl)
    seeder = make_seeder(BpftoolProcs(args.siblings_map + "_procs"))

    def log(event, human="", **fields):
        print(f"{event}: {human}", file=sys.stderr, flush=True)

    follower = DockerFollower(args.container, agent_cg, sibs, fast_cgroup_id,
                              args.window, log, seeder=seeder)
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
