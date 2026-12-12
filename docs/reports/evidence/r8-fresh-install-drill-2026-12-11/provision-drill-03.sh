#!/bin/bash
# R8 drill 2, pass E (enrolled teardown): create the disposable VM shapebox-drill-03 (fresh disks). Run as root on the libvirt parent.
set -euo pipefail
name=shapebox-drill-03
base=/var/lib/libvirt/images/agents-cloud-m0-02/noble-server-cloudimg-amd64.img
dir=/var/lib/libvirt/images/$name
test ! -e "$dir"
if virsh dominfo "$name" >/dev/null 2>&1; then echo "domain exists" >&2; exit 1; fi
# 40 GiB OS + 40 GiB data, both SPARSE (not reserved). The host floor is 95 GiB free:
# require 30 GiB of margin now, and watch the allocation during the drill.
test "$(df -B1 --output=avail /var/lib/libvirt/images | tail -1)" -gt $(( (95+30) * 1024*1024*1024 ))
printf '%s  %s\n' 04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94 "$base" | sha256sum --check --status
install -d -m 0750 -g libvirt-qemu "$dir"
install -d -m 0700 "$dir/access"
ssh-keygen -q -t ed25519 -N '' -C r8-drill-lab-test -f "$dir/access/id_ed25519"
qemu-img convert -O qcow2 "$base" "$dir/os.qcow2"
qemu-img resize "$dir/os.qcow2" 40G
truncate -s 40G "$dir/data.raw"
cat > "$dir/user-data" <<UD
#cloud-config
hostname: $name
preserve_hostname: false
ssh_pwauth: false
disable_root: false
users:
  - name: root
    ssh_authorized_keys:
      - $(cat "$dir/access/id_ed25519.pub")
package_update: true
packages: [qemu-guest-agent, xfsprogs, curl, ca-certificates, jq, python3, nftables, openssl]
runcmd:
  - [systemctl, enable, --now, qemu-guest-agent]
  - [touch, /var/lib/drill-bootstrap-ready]
UD
printf 'instance-id: %s\nlocal-hostname: %s\n' "$name" "$name" > "$dir/meta-data"
xorriso -as mkisofs -output "$dir/seed.iso" -volid cidata -joliet -rock "$dir/user-data" "$dir/meta-data" 2>/dev/null
virt-install --name "$name" --memory 12288 --vcpus 8 \
  --cpu host-passthrough \
  --disk "$dir/os.qcow2",bus=virtio \
  --disk "$dir/data.raw",format=raw,bus=virtio,serial=sbx-drill-data \
  --disk "$dir/seed.iso",device=cdrom \
  --network network=default,model=virtio \
  --channel unix,target.type=virtio,target.name=org.qemu.guest_agent.0 \
  --graphics none --video none --console pty,target_type=serial \
  --os-variant ubuntu24.04 --import --noautoconsole
virsh domuuid "$name"
virsh dumpxml "$name" > "$dir/domain.xml"
