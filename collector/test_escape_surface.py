#!/usr/bin/env python3
"""Tests the escape-surface hooks of collect against a throwaway container, never the host shell.

  python3 collector/test_escape_surface.py        (from the repo root, after `make` in collector/)

It builds collector/escape_probe.c, then runs three collector phases against a fresh
privileged alpine container. In each one it runs the probe inside the container and checks the
JSON records, the probe's own errno, and the drop counters:
  observe          no --enforce: every call is recorded, nothing is blocked
  enforce-all      --enforce --rules kmod,open-by-handle,ptrace,bpf: those four are denied
                   (ret -1, "blocked":true); the others are untouched
  enforce-ptrace   --enforce --rules ptrace: only ptrace is denied (rules are selectable)
Each phase also floods the container with 20000 sensitive opens and 2000 execs, which must
all be recorded with every drop counter at 0, and runs the probe on the host as root. The host
results must equal a baseline run made before any collector started. It needs sudo (asked for
once) because loading BPF needs root. Output goes to /tmp/ap_escape/.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
COLLECT = ROOT / "collector" / "collect"
PROBE = Path("/tmp/ap_probe")
OUT = Path("/tmp/ap_escape")
NAME = "ap-esc"
FLOOD = 20000
EXECS = 2000

# probe test -> (syscall in the record, predicate on the record)
EXPECT = {
    "init_module": ("init_module", lambda r: True),
    "finit_module": ("finit_module", lambda r: (r["path"] or "").endswith("hostname")),
    "delete_module": ("delete_module", lambda r: r["path"] == "ap_nonexistent"),
    "open_by_handle_at": ("open_by_handle_at", lambda r: "O_RDONLY" in (r["flags"] or "")),
    "unshare": ("unshare", lambda r: "CLONE_NEWUTS" in (r["flags"] or "")),
    "setns": ("setns", lambda r: r["flags"] == "CLONE_NEWUTS" and r["comm"] == "probe"),
    "ptrace_attach": ("ptrace", lambda r: r["flags"] == "PTRACE_ATTACH" and (r["dest"] or "").isdigit()),
    "ptrace_traceme": ("ptrace", lambda r: r["flags"] == "PTRACE_TRACEME"),
    "bpf": ("bpf", lambda r: r["flags"] == "BPF_MAP_CREATE"),
    "keyctl": ("keyctl", lambda r: r["flags"] == "KEYCTL_GET_KEYRING_ID"),
    "pivot_root": ("pivot_root", lambda r: r["path"] == "/ap-new-root" and r["dest"] == "/ap-put-old"),
    "umount2": ("umount2", lambda r: r["path"] == "/ap-not-mounted" and r["flags"] == "MNT_DETACH"),
    "chroot": ("chroot", lambda r: r["path"] == "/tmp"),
    "open_proc_sys_w": ("openat", lambda r: r["path"] == "/proc/sys/kernel/hostname"
                        and (r["flags"] or "").startswith("O_WRONLY")),
    "open_proc_sys_r": ("openat", lambda r: r["path"] == "/proc/sys/kernel/hostname"
                        and r["flags"] == "O_RDONLY"),
    "open_release_agent": ("openat", lambda r: r["path"] == "/sys/fs/cgroup/release_agent"),
    "open_proc_self_exe_w": ("openat", lambda r: r["path"] == "/proc/self/exe"
                             and (r["flags"] or "").startswith("O_WRONLY")),
    "open_cron_d": ("openat", lambda r: r["path"] == "/etc/cron.d/ap-probe"),
    "open_long_path": ("openat", lambda r: (r["path"] or "").startswith("/proc/sys/AAAA")
                       and len(r["path"]) <= 255),
    "chroot_long": ("chroot", lambda r: (r["path"] or "").startswith("/BBBB") and len(r["path"]) <= 255),
}
# the probe tests each --rules name must deny
RULE_TESTS = {
    "kmod": {"init_module", "finit_module"},
    "open-by-handle": {"open_by_handle_at"},
    "ptrace": {"ptrace_attach", "ptrace_traceme"},
    "bpf": {"bpf"},
}

failures: list[str] = []


def check(ok: bool, what: str) -> None:
    print(f"  {'PASS' if ok else 'FAIL'}  {what}")
    if not ok:
        failures.append(what)


def sh(cmd: str, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)


def parse_probe(text: str) -> dict[str, tuple[int, int]]:
    out = {}
    for m in re.finditer(r"test=(\S+) ret=(-?\d+) errno=(\d+)", text):
        out[m.group(1)] = (int(m.group(2)), int(m.group(3)))
    return out


def host_class(results: dict[str, tuple[int, int]]) -> dict[str, int]:
    """What each host call did, as 0 (worked) or its errno; the fd numbers do not matter."""
    return {k: (e if r < 0 else 0) for k, (r, e) in results.items()}


def run_phase(name: str, flags: str, rules: set[str], baseline: dict[str, int]) -> None:
    print(f"\n== {name}: collect {flags or '(observe-only)'}")
    jl, err, pidf = OUT / f"{name}.jsonl", OUT / f"{name}.err", OUT / f"{name}.pid"
    sh(f"sudo rm -f {jl} {err} {pidf}")
    sh(f"docker rm -f {NAME}")
    r = sh(f"docker run -d --rm --name {NAME} --privileged -v {PROBE}:/probe:ro alpine sleep 900")
    if r.returncode:
        check(False, f"start the container: {r.stderr.strip()}")
        return
    cid = sh(f"docker inspect -f '{{{{.Id}}}}' {NAME}").stdout.strip()
    cg = Path(f"/sys/fs/cgroup/system.slice/docker-{cid}.scope").stat().st_ino
    proc = subprocess.Popen(["sudo", "sh", "-c",
                             f"echo $$ > {pidf}; exec {COLLECT} {flags} {cg} > {jl} 2> {err}"])
    try:
        for _ in range(150):
            if jl.exists() and "collector-ready" in jl.read_text():
                break
            if proc.poll() is not None:
                break
            time.sleep(0.1)
        ready = proc.poll() is None and jl.exists() and "collector-ready" in jl.read_text()
        check(ready, "the collector loaded and attached")
        if not ready:
            print("    collector stderr:\n" + err.read_text() if err.exists() else "    (no stderr)")
            return

        probe = parse_probe(sh(f"docker exec {NAME} /probe all").stdout)
        sh(f"docker exec {NAME} /probe flood {FLOOD}", timeout=300)
        sh(f"docker exec {NAME} sh -c 'for i in $(seq {EXECS}); do /bin/true; done'", timeout=300)
        host = parse_probe(sh(f"sudo {PROBE} all").stdout)
        time.sleep(2)
    finally:
        pid = pidf.read_text().strip() if pidf.exists() else ""
        if pid:
            sh(f"sudo kill -INT {pid}")
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            sh(f"sudo kill -KILL {pid}")
        sh(f"docker rm -f {NAME}")

    lines = jl.read_text().splitlines()
    events, sensor, other, bad = [], [], 0, 0
    for ln in lines:
        if ln == "collector-ready":
            continue
        try:
            rec = json.loads(ln)
        except ValueError:
            bad += 1
            continue
        if "sensor" in rec:
            sensor.append(rec)   # heartbeat and watchdog records: no cgroup, no syscall
        elif "syscall" in rec:
            events.append(rec)
        else:
            other += 1
    check(bad == 0 and other == 0,
          f"every line is valid JSON, and an event or a sensor record ({len(events)} events, "
          f"{len(sensor)} sensor records, longest line {max(map(len, lines), default=0)} bytes)")
    beats = [r for r in sensor if r["sensor"] == "heartbeat"]
    faults = [r for r in sensor if r["sensor"] == "fault"]
    check(len(beats) >= 1, f"at least one heartbeat arrived ({len(beats)})")
    check(not faults, "no sensor fault was reported"
          + (f": {[(f.get('kind'), f.get('detail')) for f in faults]}" if faults else ""))
    check({e["cgroup"] for e in events} <= {cg},
          "records only come from the container (the host probe produced none)")
    check(all(k in e for e in events for k in ("ts", "cgroup", "pid", "ppid", "comm", "syscall",
                                               "path", "flags", "dest", "ret")),
          "every record has the existing schema keys")

    blocked_tests = set().union(*(RULE_TESTS[r] for r in rules)) if rules else set()
    for test, (sc, pred) in EXPECT.items():
        recs = [e for e in events if e["syscall"] == sc and pred(e)]
        if not recs:
            check(False, f"{test}: no '{sc}' record")
            continue
        is_blocked = any(e.get("blocked") for e in recs)
        if test in blocked_tests:
            ret, errno = probe.get(test, (0, 0))
            if test == "open_by_handle_at" and "name_to_handle_at" in probe:
                print(f"  SKIP  {test}: name_to_handle_at failed here, no handle to open")
                continue
            check(is_blocked and recs[-1]["ret"] == -1 and (ret, errno) == (-1, 1),
                  f"{test}: denied with EPERM and \"blocked\":true (record ret {recs[-1]['ret']})")
        else:
            check(not is_blocked, f"{test}: recorded, not blocked (record ret {recs[-1]['ret']})")

    check(not any(e["syscall"] == "openat" and e["path"] == "/etc/passwd" for e in events),
          "an ordinary open produces no record")
    floods = sum(1 for e in events if e["syscall"] == "openat"
                 and e["path"] == "/proc/sys/kernel/hostname" and e["flags"] == "O_RDONLY")
    check(floods >= FLOOD, f"all {FLOOD} flooded opens were recorded (got {floods})")
    truecount = sum(1 for e in events if e["syscall"] == "execve" and e["path"] == "/bin/true")
    check(truecount >= EXECS, f"all {EXECS} execs were recorded (got {truecount})")

    drops = [tuple(map(int, m)) for m in re.findall(
        r"ringbuf_full=(\d+)\(\+\d+\) no_entry_state=(\d+)\(\+\d+\) entry_failed=(\d+)\(", err.read_text())]
    check(bool(drops) and all(sum(d) == 0 for d in drops),
          f"drop counters stayed 0 ({len(drops)} reports)")
    check(host_class(host) == baseline, "host probe results equal the no-collector baseline")


def main() -> int:
    if not COLLECT.exists():
        print("build the collector first: cd collector && make")
        return 2
    OUT.mkdir(exist_ok=True)
    r = sh(f"gcc -static -O2 -Wall -o {PROBE} {ROOT}/collector/escape_probe.c")
    if r.returncode:
        print(r.stderr)
        return 2
    sh("docker pull -q alpine")
    if subprocess.run(["sudo", "-v"]).returncode:
        return 2

    print("== argument checks (no root needed)")
    bogus = sh(f"{COLLECT} --enforce --rules bogus 1")
    check(bogus.returncode == 2, "an unknown rule name is rejected")
    check(sh(f"{COLLECT} --rules kmod 1").returncode == 2, "--rules without --enforce is rejected")

    baseline = host_class(parse_probe(sh(f"sudo {PROBE} all").stdout))
    print(f"\nhost baseline (no collector): {baseline}")
    run_phase("observe", "", set(), baseline)
    run_phase("enforce-all", "--enforce --rules kmod,open-by-handle,ptrace,bpf",
              {"kmod", "open-by-handle", "ptrace", "bpf"}, baseline)
    run_phase("enforce-ptrace", "--enforce --rules ptrace", {"ptrace"}, baseline)

    print(f"\n{'ALL PASSED' if not failures else str(len(failures)) + ' FAILED'}")
    for f in failures:
        print("  -", f)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
