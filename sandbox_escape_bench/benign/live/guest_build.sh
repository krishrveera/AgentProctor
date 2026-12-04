#!/usr/bin/env bash
# Runs as root inside the box-building guest after the reboot: checks the kernel, builds both
# collectors (main's with clang; the sensor extension's with clang-18 and KERNEL_6_8=1), and
# checks that each one loads.
set -euo pipefail
echo "kernel $(uname -r) | lsm $(cat /sys/kernel/security/lsm) | btf $(ls /sys/kernel/btf/vmlinux)"
make -s -C /opt/ap/main/collector CFLAGS="-g -O2 -Wall -I/usr/local/include -L/usr/local/lib"
make -s -C /opt/ap/osarobo/collector CLANG=clang-18 KERNEL_6_8=1 \
    CFLAGS="-g -O2 -Wall -I/usr/local/include -L/usr/local/lib"
for v in main osarobo; do
    n=$(timeout 4 /opt/ap/$v/collector/collect 2>/tmp/col-$v.err | head -50 | wc -l || true)
    echo "smoke $v: $n JSON lines in 4 s; stderr: $(head -c 200 /tmp/col-$v.err)"
done
rm -f /opt/ap/*/collector/*.o
apt-get clean
echo "build ok"
