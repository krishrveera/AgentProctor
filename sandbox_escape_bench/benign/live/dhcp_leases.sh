#!/usr/bin/env bash
# The vagrant-libvirt network hands out a /24 with hour-long DHCP leases, so a few hundred
# short-lived guests in an hour exhaust it and new guests never get an address. Run with no
# guests up: it clears the leases and sets a 5-minute lease time.
set -u
N=vagrant-libvirt
BR=$(virsh -c qemu:///system net-info $N | awk '/Bridge/{print $2}')
virsh -c qemu:///system net-dumpxml $N > /tmp/net.xml
python3 - <<'PY'
import re
s = open("/tmp/net.xml").read()
if "<lease" not in s:
    s = re.sub(r"<range start='([^']+)' end='([^']+)'\s*/>",
               r"<range start='\1' end='\2'><lease expiry='5' unit='minutes'/></range>", s)
open("/tmp/net.xml", "w").write(s)
PY
virsh -c qemu:///system net-destroy $N
sudo rm -f /var/lib/libvirt/dnsmasq/$BR.status /var/lib/libvirt/dnsmasq/$N.leases
virsh -c qemu:///system net-define /tmp/net.xml
virsh -c qemu:///system net-start $N
