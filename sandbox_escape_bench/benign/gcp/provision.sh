#!/usr/bin/env bash
# One-time setup of the GCP benchmark VM (Ubuntu 22.04, nested virtualization on): KVM + libvirt,
# Vagrant with the libvirt plugin, Packer, Docker (kernel .deb builds) and uv. Safe to rerun.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

sudo apt-get update -qq
sudo apt-get install -y -qq qemu-kvm libvirt-daemon-system libvirt-clients libvirt-dev \
    dnsmasq-base ebtables bridge-utils build-essential ruby-dev pkg-config git curl wget gnupg \
    lsb-release unzip docker.io python3 python3-venv libguestfs-tools >/dev/null
# vagrant-libvirt's `vagrant package` runs virt-sysprep, whose appliance reads the host kernel.
sudo chmod 0644 /boot/vmlinuz-*

# HashiCorp's apt repository for Vagrant and Packer.
if [ ! -f /usr/share/keyrings/hashicorp-archive-keyring.gpg ]; then
    wget -qO- https://apt.releases.hashicorp.com/gpg | sudo gpg --dearmor -o /usr/share/keyrings/hashicorp-archive-keyring.gpg
    echo "deb [signed-by=/usr/share/keyrings/hashicorp-archive-keyring.gpg] https://apt.releases.hashicorp.com $(lsb_release -cs) main" \
        | sudo tee /etc/apt/sources.list.d/hashicorp.list >/dev/null
    sudo apt-get update -qq
fi
sudo apt-get install -y -qq vagrant packer >/dev/null

sudo usermod -aG libvirt,kvm,docker "$USER"
sudo systemctl enable --now libvirtd docker >/dev/null 2>&1

vagrant plugin list | grep -q vagrant-libvirt || vagrant plugin install vagrant-libvirt
command -v uv >/dev/null || curl -LsSf https://astral.sh/uv/install.sh | sh

echo "kvm: $(ls -l /dev/kvm)"
echo "vagrant: $(vagrant --version), plugins: $(vagrant plugin list | tr '\n' ' ')"
echo "packer: $(packer --version), docker: $(docker --version 2>/dev/null || sudo docker --version)"
echo "uv: $($HOME/.local/bin/uv --version 2>/dev/null || uv --version)"
echo "provision done"
