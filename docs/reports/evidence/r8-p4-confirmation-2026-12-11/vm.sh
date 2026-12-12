#!/bin/bash
# usage on the lab host: vm.sh SCRIPT [LOG]  — runs SCRIPT on shapebox-drill-04 as root, tees to LOG
set -o pipefail
name=shapebox-drill-04; dir=/var/lib/libvirt/images/$name
ip=$(virsh domifaddr "$name" --source lease 2>/dev/null | awk '/ipv4/{sub(/\/.*/,"",$4); print $4; exit}')
[ -n "$ip" ] || { echo "no ip" >&2; exit 9; }
o="-o BatchMode=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=$dir/access/known_hosts -o ConnectTimeout=10 -i $dir/access/id_ed25519"
if [ "$1" = "-c" ]; then shift; exec ssh $o root@"$ip" "$@"; fi
if [ "$1" = "-put" ]; then exec scp -q $o "$2" root@"$ip":"$3"; fi
if [ "$1" = "-get" ]; then exec scp -q $o root@"$ip":"$2" "$3"; fi
if [ -n "$2" ]; then ssh $o root@"$ip" bash -s < "$1" 2>&1 | tee "$2"; else ssh $o root@"$ip" bash -s < "$1" 2>&1; fi
