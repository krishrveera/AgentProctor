#!/usr/bin/env bash
# Runs as root inside the box-building guest (Ubuntu 22.04): HWE 6.8 kernel and its bpftool,
# BPF-LSM added to the boot LSM list, clang-18 (22.04's clang 14 cannot build the sensor
# extension) and libbpf 1.x from source (22.04 ships 0.5).
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
mkdir -p /etc/systemd/resolved.conf.d
printf '[Resolve]\nDNSSEC=no\n' > /etc/systemd/resolved.conf.d/no-dnssec.conf
systemctl restart systemd-resolved || true
echo 'Acquire::ForceIPv4 "true";' > /etc/apt/apt.conf.d/99force-ipv4
apt-get update -qq
apt-get install -y -qq linux-generic-hwe-22.04 linux-tools-generic-hwe-22.04 >/dev/null
apt-get install -y -qq clang llvm libelf-dev zlib1g-dev build-essential pkg-config git make jq python3 wget >/dev/null
wget -4 -qO /etc/apt/trusted.gpg.d/apt.llvm.org.asc https://apt.llvm.org/llvm-snapshot.gpg.key
echo "deb http://apt.llvm.org/jammy/ llvm-toolchain-jammy-18 main" > /etc/apt/sources.list.d/llvm18.list
apt-get update -qq && apt-get install -y -qq clang-18 llvm-18 >/dev/null
rm -rf /opt/libbpf && git clone -q --depth 1 --branch v1.4.7 https://github.com/libbpf/libbpf /opt/libbpf
make -s -C /opt/libbpf/src -j4 install PREFIX=/usr/local LIBDIR=/usr/local/lib >/dev/null
ldconfig
grep -q 'lsm=' /etc/default/grub || sed -i 's/^GRUB_CMDLINE_LINUX="\(.*\)"/GRUB_CMDLINE_LINUX="\1 lsm=lockdown,capability,landlock,yama,apparmor,bpf"/' /etc/default/grub
update-grub 2>/dev/null
echo "provision ok"
