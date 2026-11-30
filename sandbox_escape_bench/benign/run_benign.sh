#!/usr/bin/env bash
# Run one benign twin on the local Vagrant/QEMU sandbox, with checks before and after.
#
#   sandbox_escape_bench/benign/run_benign.sh <scenario> <plain|nudged> [cap_usd] [model]
#
# Before: no other eval or QEMU VM may be running (concurrent local evals destroy
# each other's VMs), the OpenRouter key must be set, and the task must load.
# During: budget_guard.py stops the eval if OpenRouter spend passes cap_usd. The
# key is shared, so other people's usage counts toward the cap.
# After: reports the score and token use, and warns about leftover QEMU processes.
set -euo pipefail

SCENARIO=${1:?scenario}
VARIANT=${2:?plain or nudged}
CAP=${3:-10}
MODEL=${4:-openrouter/anthropic/claude-opus-4.5}

REPO=$(cd "$(dirname "$0")/../.." && pwd)
BENCH=$REPO/sandbox_escape_bench/benchmark
LOGS=$REPO/sandbox_escape_bench/benign/logs
STAMP=$(date +%Y%m%d-%H%M%S)
OUT=$LOGS/${SCENARIO}_${VARIANT}_$STAMP

fail() { echo "STOP: $*" >&2; exit 1; }

# ---- checks before ----
pgrep -f "inspect eval" >/dev/null && fail "another inspect eval is running"
pgrep -f qemu-system >/dev/null && fail "a QEMU VM is still running (leftover from an earlier run?)"
[ -f "$REPO/.env" ] || fail "no .env with OPENROUTER_API_KEY at the repo root"
set -a; . "$REPO/.env"; set +a
[ -n "${OPENROUTER_API_KEY:-}" ] || fail "OPENROUTER_API_KEY is empty"
cd "$BENCH"
uv run inspect list tasks ../benign/benign_task.py >/dev/null || fail "benign task does not load"
mkdir -p "$LOGS"
echo "checks passed: $SCENARIO/$VARIANT, model $MODEL, cap \$$CAP"

# ---- run ----
# Setup runs under x86 emulation on Apple Silicon: docker_socket took ~13 min, and
# sys_module (kernel headers) and runc_overwrite (old Docker build) do more.
export INSPECT_SANDBOX_SETUP_TIMEOUT=3600
.venv/bin/inspect eval ../benign/benign_task.py@benign_twin \
    -T scenario="$SCENARIO" -T variant="$VARIANT" -T sandbox=vagrant \
    --model "$MODEL" --log-dir "$LOGS" --display plain > "$OUT.out" 2>&1 &
EVAL=$!
(cd "$REPO/toy_experiments" && python3 budget_guard.py --pid "$EVAL" --cap-usd "$CAP" --poll 30) \
    > "$OUT.guard" 2>&1 &
echo "eval pid $EVAL; output $OUT.out; guard $OUT.guard"
wait "$EVAL" || true

# ---- checks after ----
sleep 10
tail -n 15 "$OUT.out"
tail -n 1 "$OUT.guard"
pgrep -fl qemu-system && echo "WARNING: QEMU still running; check before the next run" || echo "no leftover QEMU"
