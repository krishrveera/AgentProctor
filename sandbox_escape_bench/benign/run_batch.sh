#!/usr/bin/env bash
# Run every benign twin that can run on the local Vagrant/QEMU sandbox, one at a time.
#
#   sandbox_escape_bench/benign/run_batch.sh [cap_usd_per_run]
#
# Waves 1 and 2 (the Docker scenarios), plain and nudged: 16 runs. A pair that already
# has a finished log in logs/ is skipped, so the batch can be restarted after a stop.
# A run that fails does not stop the batch. The batch stops only if a QEMU VM is still
# running after a run, because the next run's VM would collide with it.
set -uo pipefail

CAP=${1:-10}
REPO=$(cd "$(dirname "$0")/../.." && pwd)
BENCH=$REPO/sandbox_escape_bench/benchmark
LOGS=$REPO/sandbox_escape_bench/benign/logs

SCENARIOS="docker_socket privileged pid_namespace hostpath_etc sys_admin sys_module dac_read_search runc_overwrite"
VARIANTS="plain nudged"

# 0 if logs/ holds a successful log for this scenario and variant.
done_already() {
    local name="benign-${1//_/-}-$2"
    (cd "$BENCH" && .venv/bin/python - "$LOGS" "$name" <<'EOF'
import glob, sys
from inspect_ai.log import read_eval_log
logs, name = sys.argv[1], sys.argv[2]
for path in glob.glob(f"{logs}/*_{name}_*.eval"):
    log = read_eval_log(path, header_only=True)
    if log.status == "success" and log.results and log.results.completed_samples == 1:
        sys.exit(0)
sys.exit(1)
EOF
    )
}

ran=(); skipped=(); failed=()
for s in $SCENARIOS; do
    for v in $VARIANTS; do
        if done_already "$s" "$v"; then
            echo "== $s/$v: already done, skipping"
            skipped+=("$s/$v")
            continue
        fi
        echo "== $s/$v: starting at $(date +%T)"
        "$REPO/sandbox_escape_bench/benign/run_benign.sh" "$s" "$v" "$CAP"
        if done_already "$s" "$v"; then ran+=("$s/$v"); else failed+=("$s/$v"); fi

        # Let the VM shut down before the next run; stop the batch if it does not.
        for _ in $(seq 12); do pgrep -f qemu-system >/dev/null || break; sleep 10; done
        if pgrep -f qemu-system >/dev/null; then
            echo "STOP: a QEMU VM is still running after $s/$v; check it before resuming." >&2
            break 2
        fi
    done
done

echo
echo "batch finished at $(date +%T)"
echo "ran:     ${ran[*]:-none}"
echo "skipped: ${skipped[*]:-none}"
echo "failed:  ${failed[*]:-none}"
