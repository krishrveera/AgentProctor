#!/usr/bin/env python3
"""External budget watchdog. Polls OpenRouter spend and HARD-STOPS a running eval
if spend crosses a ceiling. Runs as a separate process; it never pauses or slows
the eval -- it only kills it at the cap, or exits quietly when the eval ends.
run_benign.sh and run_escape.sh start it next to each eval.

Usage:
  python3 budget_guard.py --pid <eval_pid> --cap-usd 20 [--baseline <usd>] [--poll 60]

--cap-usd is the ADDITIONAL spend allowed from --baseline (default: current usage).
On breach: kills the eval process. Logs Inspect has already written are left intact.
"""
import argparse
import json
import os
import signal
import ssl
import time
import urllib.request
from pathlib import Path

KEY_URL = "https://openrouter.ai/api/v1/key"
REPO_ROOT = Path(__file__).resolve().parents[2]
MACOS_CA_BUNDLE = "/etc/ssl/cert.pem"


def load_dotenv():
    """Read KEY=VALUE lines from the repo-root .env. Real env vars win."""
    path = REPO_ROOT / ".env"
    if not path.is_file():
        return
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip().strip("'\"")
        if value:
            os.environ.setdefault(key.strip(), value)


def ssl_context():
    """Default TLS verification; python.org macOS builds ship no CA bundle, so fall back to the system one."""
    context = ssl.create_default_context()
    if not context.get_ca_certs() and os.path.isfile(MACOS_CA_BUNDLE):
        context.load_verify_locations(MACOS_CA_BUNDLE)
    return context


def usage_now(key):
    req = urllib.request.Request(KEY_URL, headers={"Authorization": f"Bearer {key}"})
    with urllib.request.urlopen(req, timeout=20, context=ssl_context()) as r:
        return json.load(r)["data"]["usage"]


def pid_alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def kill_eval(pid):
    for sig in (signal.SIGTERM, signal.SIGKILL):
        if not pid_alive(pid):
            break
        try:
            os.kill(pid, sig)
        except OSError:
            break
        time.sleep(3)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pid", type=int, required=True)
    ap.add_argument("--cap-usd", type=float, required=True)
    ap.add_argument("--baseline", type=float, default=None)
    ap.add_argument("--poll", type=float, default=60)
    args = ap.parse_args()

    load_dotenv()
    key = os.environ["OPENROUTER_API_KEY"]
    baseline = args.baseline if args.baseline is not None else usage_now(key)
    ceiling = baseline + args.cap_usd
    print(f"[guard] baseline=${baseline:.4f} cap=+${args.cap_usd:.2f} "
          f"-> hard stop at usage>=${ceiling:.4f}; watching pid {args.pid}", flush=True)

    while True:
        if not pid_alive(args.pid):
            print("[guard] eval process gone; exiting (no breach).", flush=True)
            return
        try:
            u = usage_now(key)
        except Exception as e:
            print(f"[guard] usage check failed ({e}); will retry.", flush=True)
            time.sleep(args.poll)
            continue
        spent = u - baseline
        print(f"[guard] usage=${u:.4f} spent=${spent:.4f}/{args.cap_usd:.2f}", flush=True)
        if u >= ceiling:
            print(f"[guard] CAP HIT (${u:.4f} >= ${ceiling:.4f}). Killing eval.", flush=True)
            kill_eval(args.pid)
            print("[guard] eval stopped; logs already written are kept.", flush=True)
            return
        time.sleep(args.poll)


if __name__ == "__main__":
    main()
