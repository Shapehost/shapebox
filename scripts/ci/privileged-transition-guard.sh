#!/usr/bin/env bash
# Run the CKP-108 D3 test, TestTransitionSpawnGuardRefusalSettlesOnRealBoot
# (internal/hostruntime), which drives the real transition launch and its
# real before-spawn guard with a real runtime cgroup and network namespace.
#
# DISPOSABLE PRIVILEGED CONTAINER ONLY. As root, from the repository root, in
# golang:1.27.3 started with --privileged (cgroup v2, private cgroup
# namespace), this script changes the container itself:
#   - installs iproute2, nftables and xfsprogs when missing (apt); the
#     settlement inspects the namespace with ip and nft, as on a node;
#   - mounts a 3 GiB loop XFS (reflink) at /tmp/xfs as the fixture parent;
#   - moves the container's processes to /sys/fs/cgroup/init, enables the
#     cpu, memory and pids controllers and creates
#     /sys/fs/cgroup/system.slice/agents-cloud-helper.service;
#   - writes a /usr/bin/systemctl stub that reports that unit's delegation
#     with the caller as MainPID (delegatedAuthority's only input);
#   - runs the test binary as the only process of that unit cgroup; the test
#     then calls PrepareDelegatedCgroups, as the helper does at startup.
# It refuses to run outside a container. Never run it on a host.
#
#   scripts/ci/privileged-transition-guard.sh [-test.run regexp]
set -euo pipefail

[ -f /.dockerenv ] || { echo "privileged-transition-guard: not in a disposable container; refusing" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "privileged-transition-guard: root required" >&2; exit 2; }
grep -qs ' /sys/fs/cgroup cgroup2 rw' /proc/self/mounts || { echo "privileged-transition-guard: a writable cgroup v2 /sys/fs/cgroup is required (--privileged)" >&2; exit 2; }

if ! [ -x /usr/sbin/ip ] || ! [ -x /usr/sbin/nft ] || ! command -v mkfs.xfs >/dev/null; then
	apt-get update -qq >/dev/null
	DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends iproute2 nftables xfsprogs >/dev/null
fi

head -c16 /dev/urandom | od -An -tx1 | tr -d ' \n' > /etc/machine-id
unset GOTMPDIR
chmod 755 /tmp
if ! mountpoint -q /tmp/xfs; then
	truncate -s 3G /tmp/xfs.img
	mkfs.xfs -q -m reflink=1 /tmp/xfs.img
	mkdir -p /tmp/xfs
	mount -o loop /tmp/xfs.img /tmp/xfs
fi
chmod 700 /tmp/xfs
mkdir -p -m 700 /tmp/xfs/w /tmp/xfs/parent

cg=/sys/fs/cgroup
mkdir -p $cg/init
for p in $(cat $cg/cgroup.procs); do echo "$p" > $cg/init/cgroup.procs 2>/dev/null || true; done
echo "+cpu +memory +pids" > $cg/cgroup.subtree_control
mkdir -p $cg/system.slice/agents-cloud-helper.service
echo "+cpu +memory +pids" > $cg/system.slice/cgroup.subtree_control

cat > /usr/bin/systemctl <<'STUB'
#!/bin/sh
# privileged-transition-guard.sh: the delegation a systemd helper unit reports.
printf 'Delegate=yes\nDelegateControllers=cpu memory pids\nControlGroup=/system.slice/agents-cloud-helper.service\nMainPID=%s\n' "$PPID"
STUB
chmod 0755 /usr/bin/systemctl

go test -c -o /tmp/ht.test ./internal/hostruntime
cd internal/hostruntime
echo $$ > $cg/system.slice/agents-cloud-helper.service/cgroup.procs
if [ $# -eq 0 ]; then
	set -- -test.run '^TestTransitionSpawnGuardRefusalSettlesOnRealBoot$'
fi
exec env AGENTS_CLOUD_TRANSITION_GUARD_KERNEL_TEST=1 AGENTS_CHECKPOINT_TEST_PARENT=/tmp/xfs/parent TMPDIR=/tmp/xfs/w \
	/tmp/ht.test -test.count=1 -test.v -test.timeout 20m "$@"
