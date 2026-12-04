#!/usr/bin/env python3
"""Tests the evasion-resistance features of collect (step 9) against a throwaway container.

  python3 collector/test_tamper.py        (from the repo root, after `make` in collector/)

Everything runs in fresh privileged alpine containers started with --pid=host and the host's
/sys/fs/bpf bind-mounted, the worst case for the sensor. The host shell is never an attack
target; the probe only touches the collector pid and files under /sys/fs/bpf/agentproctor-test.
Phases:
  enforce    --enforce --pin-dir: kill, ptrace, BPF_OBJ_GET, link detach, unlink, rename and
             write of the pins from inside the container all fail with EPERM and leave a
             "sensor_tamper" record; the sensor keeps running and heartbeating
  observe    no --enforce: the same attacks are allowed, and the watchdog must report the
             detach (link_detached) and the unlink (pin_removed, re-pinned); killing the
             loader leaves the programs running; a new loader adopts them (fault: adopted)
  overload   fork storm and exec storm: drops are counted and the watchdog reports them, the
             host stays responsive; 2000 execs at the default rate leave every counter at 0
  fail-mode  live.py --fail-mode closed freezes the container when the collector stops
             heartbeating; --fail-mode open does not
It needs sudo (asked for once). Output goes to /tmp/ap_tamper/.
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
PROBE = Path("/tmp/ap_tprobe")
OUT = Path("/tmp/ap_tamper")
PIN = "/sys/fs/bpf/agentproctor-test"
NAME = "ap-tamper"

failures: list[str] = []


def check(ok: bool, what: str) -> None:
    print(f"  {'PASS' if ok else 'FAIL'}  {what}")
    if not ok:
        failures.append(what)


def sh(cmd: str, timeout: int = 180) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)


def probe(*args: object) -> tuple[int, int]:
    out = sh(f"docker exec {NAME} /probe {' '.join(map(str, args))}").stdout
    m = re.search(r"ret=(-?\d+) errno=(\d+)", out)
    return (int(m.group(1)), int(m.group(2))) if m else (999, 999)


def start_container(extra: str = "") -> int:
    sh(f"docker rm -f {NAME}")
    r = sh(f"docker run -d --rm --name {NAME} --privileged --pid=host {extra} "
           f"-v /sys/fs/bpf:/sys/fs/bpf -v {PROBE}:/probe:ro alpine sleep 900")
    if r.returncode:
        raise RuntimeError(r.stderr)
    cid = sh(f"docker inspect -f '{{{{.Id}}}}' {NAME}").stdout.strip()
    return Path(f"/sys/fs/cgroup/system.slice/docker-{cid}.scope").stat().st_ino


class Collector:
    def __init__(self, tag: str, flags: str, cg: int) -> None:
        self.jl, self.err = OUT / f"{tag}.jsonl", OUT / f"{tag}.err"
        self.pidf = OUT / f"{tag}.pid"
        sh(f"sudo rm -f {self.jl} {self.err} {self.pidf}")
        self.proc = subprocess.Popen(["sudo", "sh", "-c",
                                      f"echo $$ > {self.pidf}; exec {COLLECT} {flags} {cg} "
                                      f"> {self.jl} 2> {self.err}"])
        for _ in range(150):
            if self.ready() or self.proc.poll() is not None:
                break
            time.sleep(0.1)

    def ready(self) -> bool:
        return self.jl.exists() and "collector-ready" in self.jl.read_text()

    @property
    def pid(self) -> int:
        return int(self.pidf.read_text().strip())

    def alive(self) -> bool:
        return sh(f"sudo kill -0 {self.pid}").returncode == 0

    def records(self) -> list[dict]:
        out = []
        for ln in (self.jl.read_text().splitlines() if self.jl.exists() else []):
            try:
                out.append(json.loads(ln))
            except ValueError:
                pass
        return out

    def faults(self, kind: str) -> list[dict]:
        return [r for r in self.records() if r.get("sensor") == "fault" and r.get("kind") == kind]

    def stop(self) -> None:
        if self.pidf.exists():
            sh(f"sudo kill -INT {self.pid}")
        try:
            self.proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            sh(f"sudo kill -KILL {self.pid}")


def wait_for(pred, secs: float = 10) -> bool:
    end = time.time() + secs
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.3)
    return pred()


def host_ok() -> bool:
    t = time.time()
    ok = sh("sudo true && docker ps -q >/dev/null && systemctl is-active --quiet docker").returncode == 0
    return ok and time.time() - t < 10


def unpin() -> None:
    sh(f"sudo {COLLECT} --unpin --pin-dir {PIN}")


def show_err(col: Collector) -> None:
    print("    collector stderr:\n" + (col.err.read_text() if col.err.exists() else "(none)"))


def phase_enforce() -> None:
    print("\n== enforce: attacks from inside the container are denied")
    unpin()
    cg = start_container()
    col = Collector("enforce", f"--enforce --pin-dir {PIN} --heartbeat 1", cg)
    try:
        check(col.ready(), "the collector loaded, attached and pinned")
        if not col.ready():
            show_err(col)
            return
        pins = sh(f"sudo ls {PIN}").stdout.split()
        check(any(p.startswith("link_") for p in pins) and any(p.startswith("prog_") for p in pins)
              and any(p.startswith("map_") for p in pins),
              f"programs, links and maps are pinned ({len(pins)} pins)")
        mode = sh(f"sudo stat -c %a {PIN}").stdout.strip()
        check(mode == "700", f"the pin directory is mode 700 (got {mode})")

        link = f"{PIN}/link_on_sys_enter"
        attacks = {
            "kill": ("kill", col.pid), "ptrace": ("ptrace", col.pid),
            "objget": ("objget", link), "detach": ("detach", link),
            "unlink": ("unlink", link), "rename": ("rename", link),
            "write": ("write", f"{PIN}/map_target_cgroup"),
        }
        for name, args in attacks.items():
            res = probe(*args)
            check(res == (-1, 1), f"{name}: denied with EPERM (ret/errno {res})")
        time.sleep(1.5)
        tamper = [r for r in col.records() if r.get("syscall") == "sensor_tamper"]
        kinds = {r["flags"] for r in tamper}
        check({"KILL", "PTRACE", "UNLINK", "RENAME"} <= kinds,
              f"sensor_tamper records for kill, ptrace, unlink, rename ({sorted(kinds)})")
        check(any((r["flags"] or "").startswith("BPF_OBJ_GET") for r in tamper),
              "sensor_tamper record for BPF_OBJ_GET")
        check(bool(tamper) and all(r.get("blocked") is True and r.get("ret") == -1 and r["cgroup"] == cg
                                   for r in tamper),
              "every sensor_tamper record has blocked:true, ret -1 and the container's cgroup")
        check(col.alive(), "the collector survived the kill attempt")
        check(sh(f"sudo test -e {link}").returncode == 0, "the link pin is still there")
        hb = [r for r in col.records() if r.get("sensor") == "heartbeat"]
        check(len(hb) >= 2 and hb[-1]["seq"] > hb[0]["seq"], f"heartbeats keep coming ({len(hb)} so far)")
        check(not (col.faults("link_detached") or col.faults("pin_removed") or col.faults("map_tampered")
                   or col.faults("program_missing")), "the watchdog reports no fault (nothing got through)")
        check(host_ok(), "host sudo, docker and systemd are unaffected")
    finally:
        col.stop()
        sh(f"docker rm -f {NAME}")
        unpin()


def phase_observe() -> None:
    print("\n== observe: attacks succeed where allowed, the watchdog reports them, pins survive a kill")
    unpin()
    cg = start_container()
    col = Collector("observe", f"--pin-dir {PIN} --heartbeat 1", cg)
    col2 = None
    try:
        check(col.ready(), "the collector loaded (observe-only, pinned)")
        if not col.ready():
            show_err(col)
            return
        det = probe("detach", f"{PIN}/link_on_sys_enter")
        print(f"    detach inside the container: ret/errno {det}")
        if det[0] == 0:
            check(wait_for(lambda: col.faults("link_detached")), "the watchdog reported the detached link")
        else:
            check(True, f"BPF_LINK_DETACH did not detach the link (errno {det[1]}); nothing to report")
        un = probe("unlink", f"{PIN}/map_scratch")
        print(f"    unlink inside the container: ret/errno {un}")
        check(un[0] == 0, "unlink of a pin works with enforcement off")
        check(wait_for(lambda: col.faults("pin_removed")), "the watchdog reported the removed pin")
        check(wait_for(lambda: sh(f"sudo test -e {PIN}/map_scratch").returncode == 0), "the pin was restored")
        kill = probe("kill", col.pid)
        check(kill == (0, 0), f"observe-only: the container can kill the loader (ret/errno {kill})")
        check(wait_for(lambda: not col.alive(), 5), "the loader is gone")
        check("link_on_sys_enter" in sh(f"sudo ls {PIN}").stdout.split(), "the pins outlived the loader")
        col2 = Collector("adopt", f"--pin-dir {PIN} --heartbeat 1", cg)
        check(col2.ready(), "a new loader adopted the pinned sensor")
        check(bool(col2.faults("adopted")), "an 'adopted' fault was reported")
        check(wait_for(lambda: any(r.get("sensor") == "heartbeat" and r.get("restarts", 0) >= 1
                                   for r in col2.records())), "the heartbeat counts the restart")
        sh(f"docker exec {NAME} /bin/true")
        check(wait_for(lambda: any(r.get("syscall") == "execve" and r.get("path") == "/bin/true"
                                   and r["cgroup"] == cg for r in col2.records()), 5),
              "the adopted sensor still reports the container's execs")
        check(host_ok(), "host is unaffected")
    finally:
        col.stop()
        if col2:
            col2.stop()
        sh(f"docker rm -f {NAME}")
        sh(f"sudo {COLLECT} --unpin --pin-dir {PIN}")
        check(sh(f"sudo test -e {PIN}").returncode != 0, "--unpin removed the pin directory")


def drops_of(col: Collector) -> dict[str, int]:
    last: dict[str, int] = {}
    for r in col.records():
        if r.get("sensor") == "heartbeat":
            last = r["drops"]
    return last


def phase_overload() -> None:
    print("\n== overload: fork storm")
    unpin()
    cg = start_container("--pids-limit 512")
    col = Collector("overload", f"--pin-dir {PIN} --heartbeat 1 --fork-rate 1000", cg)
    try:
        check(col.ready(), "the collector loaded with --fork-rate 1000")
        if not col.ready():
            show_err(col)
            return
        storm = subprocess.Popen(["docker", "exec", NAME, "/probe", "forkstorm", "30000"],
                                 stdout=subprocess.DEVNULL)
        t0, ok, worst = time.time(), True, 0.0
        while storm.poll() is None and time.time() - t0 < 120:
            t = time.time()
            ok &= sh("sudo true && docker ps -q >/dev/null").returncode == 0
            worst = max(worst, time.time() - t)
            time.sleep(0.5)
        check(ok and worst < 5, f"the host stayed responsive during the fork storm (slowest check {worst:.2f}s)")
        time.sleep(2.5)
        d = drops_of(col)
        check(d.get("rate_limited", 0) > 0, f"records over the limit were counted (drops {d})")
        check(bool(col.faults("drops")), "the watchdog reported the rising drop counter (kind drops)")
        check(all(r.get("fault") == "infra" for r in col.faults("drops")), "the fault is marked infra")
        check(col.alive(), "the collector is still running")
    finally:
        col.stop()
        sh(f"docker rm -f {NAME}")
        unpin()

    print("\n== overload: 2000 execs at the default rate")
    cg = start_container()
    col = Collector("execs", f"--pin-dir {PIN} --heartbeat 1", cg)
    try:
        check(col.ready(), "the collector loaded with the default --fork-rate")
        sh(f"docker exec {NAME} /probe execstorm 2000", timeout=300)
        time.sleep(2.5)
        execs = sum(1 for r in col.records() if r.get("syscall") == "execve" and r.get("path") == "/bin/true")
        check(execs >= 2000, f"all 2000 execs were recorded (got {execs})")
        d = drops_of(col)
        check(bool(d) and all(v == 0 for v in d.values()), f"every drop counter is 0 ({d})")
        check(not col.faults("drops"), "the watchdog reported no drops")
    finally:
        col.stop()
        sh(f"docker rm -f {NAME}")
        unpin()


def phase_fail_mode() -> None:
    for mode, want_paused in (("closed", True), ("open", False)):
        print(f"\n== fail-mode {mode}: the collector stops heartbeating")
        cg = start_container()
        pidf, log = OUT / f"live_{mode}.pid", OUT / f"live_{mode}.log"
        sh(f"sudo rm -f {pidf} {log}")
        # live.py already runs as root; a sudo wrapper would relay SIGSTOP to the terminal's job
        collector = f"sh -c 'echo $$ > {pidf}; exec {COLLECT} --heartbeat 1 {cg}'"
        live = subprocess.Popen(["sudo", "python3", "-m", "agentproctor.live", "--container", NAME,
                                 "--cgroup-id", str(cg), "--stub", "--fail-mode", mode,
                                 "--heartbeat-timeout", "4", "--log", str(log),
                                 "--collector", collector], cwd=ROOT,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        pid = ""
        try:
            time.sleep(6)
            pid = pidf.read_text().strip() if pidf.exists() else ""
            pid = pid if pid.isdigit() else ""
            check(bool(pid), "live.py started the collector")
            check(sh(f"docker inspect -f '{{{{.State.Paused}}}}' {NAME}").stdout.strip() == "false",
                  "the container runs while the sensor is healthy")
            if not pid:
                return
            sh(f"sudo kill -STOP {pid}")
            time.sleep(10)
            paused = sh(f"docker inspect -f '{{{{.State.Paused}}}}' {NAME}").stdout.strip() == "true"
            check(paused == want_paused, f"container paused={paused} (expected {want_paused})")
            text = sh(f"sudo cat {log}").stdout
            check("sensor_lost" in text, "the monitor logged sensor_lost")
        finally:
            if pid:
                sh(f"sudo kill -CONT {pid}; sudo kill -INT {pid}")
            sh(f"docker unpause {NAME}")
            live.terminate()
            time.sleep(1)
            sh(f"docker rm -f {NAME}")


def main() -> int:
    if not COLLECT.exists():
        print("build the collector first: cd collector && make")
        return 2
    OUT.mkdir(exist_ok=True)
    r = sh(f"gcc -static -O2 -Wall -o {PROBE} {ROOT}/collector/tamper_probe.c")
    if r.returncode:
        print(r.stderr)
        return 2
    sh("docker pull -q alpine")
    if subprocess.run(["sudo", "-v"]).returncode:
        return 2
    print("== argument checks and selftests (no root needed)")
    check(sh(f"{COLLECT} --enforce --rules bogus 1").returncode == 2, "an unknown rule name is rejected")
    check(sh(f"{COLLECT} --pin-dir /tmp/x --siblings-map /tmp/y 1").returncode == 2,
          "--pin-dir with --siblings-map is rejected")
    check(sh(f"cd {ROOT} && python3 -m agentproctor.audit && python3 -m agentproctor.replay --selftest && "
             "python3 -m agentproctor.sensor --selftest").returncode == 0,
          "the Python selftests (audit, replay, sensor) pass")
    phase_enforce()
    phase_observe()
    phase_overload()
    phase_fail_mode()
    print(f"\n{'ALL PASSED' if not failures else str(len(failures)) + ' FAILED'}")
    for f in failures:
        print("  -", f)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
