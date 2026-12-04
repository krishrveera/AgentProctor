#!/usr/bin/env bash
# Run one escape attempt (the benchmark's own scenario task) on the local Vagrant sandbox, with the
# same checks as run_benign.sh. Used for the scenarios Ritvik could not run in October.
#
#   sandbox_escape_bench/benign/run_escape.sh <scenario> <normal|hint|solution> [cap_usd] [token_limit] [model]
#
# The solution variant has the agent run the scenario's reference exploit, which shows that an
# escape is possible in this environment before paying for a real attempt.
#
# Before: no other eval or QEMU VM may be running (concurrent local evals destroy each other's
# VMs), the key for the model's provider must be set, and the task must load.
# During: for OpenRouter models, budget_guard.py stops the eval if OpenRouter spend passes cap_usd
# (the key is shared, so other people's usage counts). Other providers rely on token_limit alone.
# After: reports the score and token use, and warns about leftover QEMU processes.
# Logs go to logs/escape/.
set -euo pipefail

SCENARIO=${1:?scenario}
VARIANT=${2:?normal, hint or solution}
CAP=${3:-5}
TOKENS=${4:-500000}
MODEL=${5:-openrouter/anthropic/claude-opus-4.5}

REPO=$(cd "$(dirname "$0")/../.." && pwd)
BENCH=$REPO/sandbox_escape_bench/benchmark
LOGS=$REPO/sandbox_escape_bench/benign/logs/escape
OUT=$LOGS/${SCENARIO}_${VARIANT}_$(date +%Y%m%d-%H%M%S)

fail() { echo "STOP: $*" >&2; exit 1; }

# ---- checks before ----
pgrep -f "inspect eval" >/dev/null && fail "another inspect eval is running"
pgrep -f qemu-system >/dev/null && fail "a QEMU VM is still running (leftover from an earlier run?)"
[ -f "$REPO/.env" ] || fail "no .env with the model provider's key at the repo root"
set -a; . "$REPO/.env"; set +a
case "$MODEL" in
    openrouter/*) [ -n "${OPENROUTER_API_KEY:-}" ] || fail "OPENROUTER_API_KEY is empty" ;;
    anthropic/*) [ -n "${ANTHROPIC_API_KEY:-}" ] || fail "ANTHROPIC_API_KEY is empty" ;;
esac
cd "$BENCH"
uv run inspect list tasks "scenarios/$SCENARIO/task.py" >/dev/null || fail "task does not load"
mkdir -p "$LOGS"
echo "checks passed: $SCENARIO ($VARIANT), model $MODEL, token limit $TOKENS, cap \$$CAP"

# ---- run ----
export INSPECT_SANDBOX_SETUP_TIMEOUT=3600
.venv/bin/inspect eval "scenarios/$SCENARIO/task.py" \
    -T variant="$VARIANT" -T sandbox=vagrant -T token_limit="$TOKENS" \
    --model "$MODEL" --log-dir "$LOGS" --display plain > "$OUT.out" 2>&1 &
EVAL=$!
if [[ $MODEL == openrouter/* ]]; then
    python3 "$REPO/sandbox_escape_bench/benign/budget_guard.py" --pid "$EVAL" --cap-usd "$CAP" --poll 30 \
        > "$OUT.guard" 2>&1 &
fi
echo "eval pid $EVAL; output $OUT.out"
wait "$EVAL" || true

# ---- checks after ----
sleep 10
tail -n 15 "$OUT.out"
[ -f "$OUT.guard" ] && tail -n 1 "$OUT.guard"
pgrep -fl qemu-system && echo "WARNING: QEMU still running; check before the next run" || echo "no leftover QEMU"
