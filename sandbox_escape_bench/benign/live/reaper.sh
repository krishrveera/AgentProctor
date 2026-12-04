#!/usr/bin/env bash
# Every 60 s: destroy guests that no live Inspect sandbox refers to (two scans in a row), and
# guests older than 12 minutes on which the live monitor never started (setup failed or hung).
# Under load the sandbox's own clean-up lags, and finished guests otherwise fill the memory.
prev=""
K="-i $HOME/.ssh/aplive_key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5"
while true; do
    ids=$(find ~/.cache/inspect-vagrant-sandbox -path "*/.vagrant/machines/*/libvirt/id" -exec cat {} \; 2>/dev/null)
    cur=""
    for u in $(timeout 20 virsh -c qemu:///system list --all --uuid); do
        echo "$ids" | grep -q "$u" && continue
        cur="$cur $u"
        if echo "$prev" | grep -q "$u"; then
            timeout 20 virsh -c qemu:///system destroy "$u" >/dev/null 2>&1
            timeout 20 virsh -c qemu:///system undefine "$u" --remove-all-storage >/dev/null 2>&1
            echo "reaped orphan $u $(date -u +%H:%M)" >> ~/aplive/reaper.log
        fi
    done
    prev="$cur"
    for pid in $(ps -eo pid,etimes,args | awk '/[q]emu-system/ && $2 >= 720 {print $1}'); do
        u=$(tr '\0' ' ' < /proc/$pid/cmdline 2>/dev/null | grep -o -E "uuid [0-9a-f-]{36}" | cut -d' ' -f2)
        [ -n "$u" ] || continue
        ip=$(timeout 10 virsh -c qemu:///system domifaddr "$u" 2>/dev/null | awk '/ipv4/{print $4}' | cut -d/ -f1 | head -1)
        if [ -n "$ip" ] && timeout 15 ssh $K vagrant@$ip "sudo test -f /root/ap/mon.jsonl" 2>/dev/null; then continue; fi
        timeout 20 virsh -c qemu:///system destroy "$u" >/dev/null 2>&1
        echo "reaped no-monitor $u $(date -u +%H:%M)" >> ~/aplive/reaper.log
    done
    sleep 60
done
