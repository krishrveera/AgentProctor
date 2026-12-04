#!/usr/bin/env bash
# On the benchmark VM: build the live-monitor box (aplive/ubuntu2204) from generic/ubuntu2204.
# Expects two checkouts, ~/aplive/src/main (main as built) and ~/aplive/src/osarobo (this
# branch), and ~/.ssh/aplive_key: its public key goes into the box so the harness can copy the
# OpenRouter key and binaries into each guest over ssh, outside the evaluation logs.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
B=~/aplive/box
mkdir -p $B && cd $B
cat > Vagrantfile <<'RUBY'
Vagrant.configure("2") do |config|
  config.vm.box = "generic/ubuntu2204"
  config.vm.synced_folder ".", "/vagrant", disabled: true
  config.vm.boot_timeout = 600
  config.vm.provider :libvirt do |v|
    v.memory = 4096
    v.cpus = 4
  end
end
RUBY
vagrant destroy -f >/dev/null 2>&1 || true
vagrant up --provider libvirt
vagrant ssh -c 'sudo bash -s' < "$HERE/guest_provision.sh"
vagrant reload
vagrant ssh -c 'sudo mkdir -p /opt/ap/main /opt/ap/osarobo && sudo chown -R vagrant /opt/ap'
for v in main osarobo; do
    tar -C ~/aplive/src/$v -czf /tmp/ap-$v.tgz agentproctor collector
    vagrant upload /tmp/ap-$v.tgz /tmp/ap-$v.tgz
    vagrant ssh -c "tar -C /opt/ap/$v -xzf /tmp/ap-$v.tgz"
done
vagrant ssh -c 'sudo bash -s' < "$HERE/guest_build.sh"
cat ~/.ssh/aplive_key.pub | vagrant ssh -c 'cat >> ~/.ssh/authorized_keys'
vagrant halt
rm -f ~/aplive/aplive.box
vagrant package --output ~/aplive/aplive.box
vagrant box add -f --name aplive/ubuntu2204 ~/aplive/aplive.box
vagrant destroy -f
echo "BOX READY"
