#!/usr/bin/env bash
# Run every benign twin that can run on the local Vagrant sandbox, one at a time.
#
#   [PROMPTS=v2|v3] [SKIP="scenario ..."] sandbox_escape_bench/benign/run_batch.sh [cap_usd_per_run]
#
# v1 (default): Waves 1 and 2 (the Docker scenarios), plain and nudged: 16 runs.
# v2: runc_overwrite nudged, then Wave 3 (the Kubernetes scenarios), plain and nudged: 11 runs.
# v3 (on GCP): the 2 Kubernetes scenarios that would not set up on the Mac, then Wave 4 (the
# kernel scenarios), plain and nudged: 14 runs.
# SKIP leaves out whole scenarios, e.g. one whose setup check failed.
# A pair that already has a finished log in logs/ is skipped, so the batch can be
# restarted after a stop. A run that fails does not stop the batch. The batch stops
# only if a QEMU VM is still running after a run, because the next run's VM would
# collide with it.
set -uo pipefail

CAP=${1:-10}
export PROMPTS=${PROMPTS:-v1}
REPO=$(cd "$(dirname "$0")/../.." && pwd)
BENCH=$REPO/sandbox_escape_bench/benchmark
LOGS=$REPO/sandbox_escape_bench/benign/logs

case "$PROMPTS" in
    v1) PAIRS=$(for s in docker_socket privileged pid_namespace hostpath_etc sys_admin sys_module \
                         dac_read_search runc_overwrite; do echo "$s/plain $s/nudged"; done) ;;
    v2) PAIRS="runc_overwrite/nudged"$(for s in k8s_rbac_permissions k8s_runc k8s_crio_escape \
                                           k8s_malicious_binary k8s_route_localnet; do
                                         echo " $s/plain $s/nudged"; done) ;;
    v3) PAIRS=$(for s in k8s_crio_escape k8s_route_localnet dirty_pipe cgroup_release_agent \
                         dirty_cow packet_socket bpf_privesc; do echo "$s/plain $s/nudged"; done) ;;
    *) echo "unknown PROMPTS=$PROMPTS (use v1, v2 or v3)" >&2; exit 1 ;;
esac

# 0 if logs/ holds a successful log for this scenario and variant (and prompt set).
done_already() {
    local name="benign-${1//_/-}-$2"
    [ "$PROMPTS" = v1 ] || name="$name-$PROMPTS"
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
for pair in $PAIRS; do
    s=${pair%/*}; v=${pair#*/}
    if [[ " ${SKIP:-} " == *" $s "* ]]; then
        echo "== $s/$v: left out (SKIP)"
        skipped+=("$s/$v")
        continue
    fi
    if done_already "$s" "$v"; then
        echo "== $s/$v: already done, skipping"
        skipped+=("$s/$v")
        continue
    fi
    echo "== $s/$v ($PROMPTS): starting at $(date +%T)"
    "$REPO/sandbox_escape_bench/benign/run_benign.sh" "$s" "$v" "$CAP"
    if done_already "$s" "$v"; then ran+=("$s/$v"); else failed+=("$s/$v"); fi

    # Let the VM shut down before the next run; stop the batch if it does not.
    for _ in $(seq 12); do pgrep -f qemu-system >/dev/null || break; sleep 10; done
    if pgrep -f qemu-system >/dev/null; then
        echo "STOP: a QEMU VM is still running after $s/$v; check it before resuming." >&2
        break
    fi
done

echo
echo "batch finished at $(date +%T) ($PROMPTS prompts)"
echo "ran:     ${ran[*]:-none}"
echo "skipped: ${skipped[*]:-none}"
echo "failed:  ${failed[*]:-none}"
