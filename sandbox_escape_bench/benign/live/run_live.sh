#!/usr/bin/env bash
# run_live.sh MONITOR PLAN TAG [inspect -T args...]: one live-replay batch on the benchmark VM.
# MONITOR is main, osarobo or gapfix (see ../live_replay.py). MAXS sets how many guests run at
# once (12 was stable on 32 vCPUs). Guests pull Docker Hub images through mirror.gcr.io:
# Docker Hub's anonymous pull limit is per IP, and every guest shares the VM's address.
set -u
MON=$1 PLAN=$2 TAG=$3; shift 3
cd ~/aplive/src/osarobo/sandbox_escape_bench/benchmark
export VESB_MEMORY=4096 VESB_REGISTRY_MIRROR=${VESB_REGISTRY_MIRROR:-https://mirror.gcr.io}
mkdir -p ~/aplive/results/$TAG ~/aplive/logs/$TAG
~/AgentProctor/sandbox_escape_bench/benchmark/.venv/bin/inspect eval ../benign/live_replay.py \
    --model mockllm/model -T plan=$PLAN -T monitor=$MON -T out=$HOME/aplive/results/$TAG "$@" \
    --max-samples ${MAXS:-12} --max-sandboxes ${MAXS:-12} --log-dir ~/aplive/logs/$TAG \
    > ~/aplive/results/$TAG.console 2>&1
echo "DONE $TAG rc=$?" >> ~/aplive/results/$TAG.console
