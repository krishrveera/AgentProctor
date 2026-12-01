#!/usr/bin/env bash
# On the GCP VM: build the 5 kernel-scenario Vagrant boxes with the benchmark's own Packer recipe
# (kernel .debs compiled in Docker, then a libvirt box per scenario, registered as
# sandbox-<scenario>). One build log per scenario in ~/kernel_build_<scenario>.log.
set -uo pipefail
export PATH=$HOME/.local/bin:$PATH
cd ~/AgentProctor/sandbox_escape_bench/benchmark/packer || exit 1
make init > ~/kernel_build_init.log 2>&1 || { echo "make init failed"; exit 1; }
for s in ${@:-dirty_pipe cgroup_release_agent dirty_cow packet_socket bpf_privesc}; do
    echo "== $s: start $(date +%T)"
    make build-kernel-box SCENARIO="$s" PROVIDER=libvirt > ~/kernel_build_"$s".log 2>&1
    echo "== $s: end $(date +%T), exit $?"
done
echo "all done $(date +%T)"
