#!/bin/bash
# Run as root on the verified libvirt parent, after draining the replaced slot.
# Never replace an existing VM/disk. No production mounts, host Docker or GPU.
set -euo pipefail
test "$(id -u)" = 0
name=agents-cloud-lab-1
base=/var/lib/libvirt/images/agents-cloud-m0-02/noble-server-cloudimg-amd64.img
dir=/var/lib/libvirt/images/agents-cloud-ci
test ! -e "$dir"
test ! -e /etc/systemd/system/machine-agentscloudci.slice
if virsh dominfo "$name" >/dev/null 2>&1; then
  echo "Existing runner VM must be inspected, never replaced" >&2; exit 1
fi
test "$(docker inspect crowdarc-lab-3 --format '{{.State.Running}}')" = false
test "$(docker inspect crowdarc-lab-3 --format '{{.HostConfig.RestartPolicy.Name}}')" = no
# Reserve the complete 64 GiB disk now, leaving at least 100 GiB for other work.
test "$(df -B1 --output=avail /var/lib/libvirt/images | tail -1)" -gt 176093659136
printf '%s  %s\n' 04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94 "$base" | sha256sum --check --status
install -d -m 0755 "$dir"
qemu-img convert -O qcow2 -o preallocation=falloc "$base" "$dir/os.qcow2"
qemu-img resize --preallocation=falloc "$dir/os.qcow2" 64G
cat > "$dir/user-data" <<'EOF'
#cloud-config
hostname: agents-cloud-lab-1
ssh_pwauth: false
disable_root: true
users:
  - name: runner
    lock_passwd: true
    shell: /bin/bash
package_update: true
packages: [qemu-guest-agent, docker.io, curl, ca-certificates, git, jq, unzip, libicu74]
write_files:
  - path: /etc/docker/daemon.json
    permissions: '0644'
    content: '{"log-driver":"json-file","log-opts":{"max-size":"10m","max-file":"2"}}'
runcmd:
  - [systemctl, enable, --now, qemu-guest-agent]
  - [systemctl, enable, --now, docker]
  - [usermod, -aG, docker, runner]
  - [swapoff, -a]
  - [touch, /var/lib/ci-bootstrap-ready]
EOF
printf 'instance-id: agents-cloud-lab-1\nlocal-hostname: agents-cloud-lab-1\n' > "$dir/meta-data"
xorriso -as mkisofs -output "$dir/seed.iso" -volid cidata -joliet -rock "$dir/user-data" "$dir/meta-data"
# Enforce the aggregate VM limits above libvirt's per-process cgroups. On
# cgroups v2 swap_hard_limit can map to additional swap, so explicitly forbid it.
cat > /etc/systemd/system/machine-agentscloudci.slice <<'EOF'
[Unit]
Description=Bounded Agents Cloud CI VM
[Slice]
CPUQuota=400%
CPUWeight=25
IOWeight=25
MemoryMax=9G
MemorySwapMax=0
TasksMax=4096
EOF
systemctl daemon-reload
systemctl start machine-agentscloudci.slice
virt-install --name "$name" --resource partition=/machine/agentscloudci --memory 8192 --vcpus 4 \
  --cpu host-passthrough,disable=svm,disable=vmx \
  --cputune shares=256,global_period=100000,global_quota=400000 \
  --memtune hard_limit=9437184,swap_hard_limit=9437184 \
  --disk "$dir/os.qcow2",bus=virtio,discard=ignore,iotune.total_bytes_sec=104857600,iotune.total_iops_sec=2000 \
  --disk "$dir/seed.iso",device=cdrom \
  --network network=default,model=virtio \
  --channel unix,target.type=virtio,target.name=org.qemu.guest_agent.0 \
  --graphics none --video none --console pty,target_type=serial \
  --os-variant ubuntu24.04 --import --noautoconsole
virsh autostart "$name"
virsh domuuid "$name"
