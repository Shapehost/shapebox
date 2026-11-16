#!/usr/bin/env bash
# Candidate only: never installs a host kernel or replaces the working lab image.
set -euo pipefail
umask 077
base=/var/lib/agents-cloud/kernel-builds
commit=b0247852c90459c6b671d5f8305e091a01896677
tag=microvm-kernel-6.1.167-27.319.amzn2023
config_sha=adbc70ab5e89213ba00594b12d25e09bdf8bb1ed3c252d7449326bb14c22963b
[[ $EUID == 0 && $(uname -m) == x86_64 ]] || { echo 'Requires isolated lab root x86_64' >&2; exit 1; }
lab_identity="$(hostname):$(tr '[:upper:]' '[:lower:]' < /sys/class/dmi/id/product_uuid)"
case "$lab_identity" in
  agents-cloud-m0-01:7d884427-4524-4109-a73b-fc847229a72d|agents-cloud-m0-02:cb9d447f-5fc1-4e42-9358-4db0d7925d83) ;;
  *) echo 'Wrong isolated lab hostname/SMBIOS UUID' >&2; exit 1 ;;
esac
for tool in git curl sha256sum make gcc flex bison perl python3 bc timeout systemd-run tar; do command -v "$tool" >/dev/null; done
if [[ ${1:-} != --worker ]]; then
  [[ $# == 0 ]] || { echo 'Usage: build-android-kernel.sh' >&2; exit 1; }
  [[ $(findmnt -n -o TARGET -T /var/lib/agents-cloud) == /var/lib/agents-cloud ]] || { echo 'Dedicated lab data mount required' >&2; exit 1; }
  [[ $(df -Pk /var/lib/agents-cloud | awk 'NR==2 {print $4}') -ge 20971520 ]] || { echo 'Requires 20GiB available lab data disk' >&2; exit 1; }
  [[ $(awk '/MemAvailable:/ {print $2}' /proc/meminfo) -ge 10485760 ]] || { echo 'Requires 10GiB available RAM' >&2; exit 1; }
  mkdir -p "$base"
  run=$(mktemp -d "$base/candidate-XXXXXXXX")
  cp -- "$(readlink -f "$0")" "$run/build-script.sh"
  echo "Build directory: $run"
  exec systemd-run --unit="agents-cloud-kernel-${run##*-}" --wait --pipe --collect \
    -p MemoryMax=8G -p MemorySwapMax=0 -p CPUQuota=200% -p TasksMax=128 \
    -p RuntimeMaxSec=3600 -p KillMode=control-group \
    /bin/bash "$run/build-script.sh" --worker "$run"
fi
[[ $# == 2 && $2 == "$base"/candidate-* && -d $2 ]] || exit 1
run=$2
exec > >(tee "$run/build.log") 2>&1
trap 'rc=$?; printf "%s\n" "$rc" > "$run/exit-code"' EXIT
cd "$run"
export LC_ALL=C TZ=UTC KBUILD_BUILD_USER=agents-cloud KBUILD_BUILD_HOST=m0-candidate
export KBUILD_BUILD_TIMESTAMP='2026-01-01 00:00:00 UTC' KBUILD_BUILD_VERSION=1
export SOURCE_DATE_EPOCH=1767225600
mkdir source output
# No moving branch: require the fetched annotated release tag to resolve exactly.
git -C source init -q
git -C source remote add origin https://github.com/amazonlinux/linux.git
timeout 600 git -C source fetch --depth=1 origin "refs/tags/$tag"
[[ $(git -C source rev-parse 'FETCH_HEAD^{commit}') == "$commit" ]]
git -C source checkout --detach -q "$commit"
curl --fail --location --proto '=https' --tlsv1.2 --max-time 60 \
  https://raw.githubusercontent.com/firecracker-microvm/firecracker/v1.16.0/resources/guest_configs/microvm-kernel-ci-x86_64-6.1.config -o base.config
printf '%s  base.config\n' "$config_sha" | sha256sum -c -
cp base.config output/.config
source/scripts/config --file output/.config \
  --enable ANDROID_BINDER_IPC --enable ANDROID_BINDERFS \
  --set-str ANDROID_BINDER_DEVICES binder,hwbinder,vndbinder \
  --enable MEMFD_CREATE --enable IPV6 --enable NF_TABLES --enable NF_TABLES_IPV6 --enable NF_TABLES_INET --enable NFT_MASQ --enable DMA_SHARED_BUFFER \
  --enable DMABUF_HEAPS --enable DMABUF_HEAPS_SYSTEM \
  --disable LOCALVERSION_AUTO --set-str LOCALVERSION -agents-cloud-android-candidate
make -C source O="$run/output" olddefconfig
for flag in ANDROID_BINDER_IPC ANDROID_BINDERFS MEMFD_CREATE IPV6 NF_TABLES NF_TABLES_IPV6 NF_TABLES_INET NFT_MASQ NFT_COMPAT NETFILTER_XTABLES NF_CONNTRACK NF_NAT NFT_CT NFT_NAT DMA_SHARED_BUFFER DMABUF_HEAPS DMABUF_HEAPS_SYSTEM VIRTIO_VSOCKETS EXT4_FS; do
  grep -qx "CONFIG_${flag}=y" output/.config || { echo "Missing required built-in: $flag"; exit 1; }
done
gcc --version > compiler.txt
make --version > make-version.txt
git -C source rev-parse HEAD > source-commit.txt
timeout --kill-after=30 2700 make -C source O="$run/output" -j2 vmlinux
cp output/.config final.config
sha256sum base.config final.config output/vmlinux build-script.sh > SHA256SUMS
python3 - "$run" "$commit" "$tag" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1])
(p/'candidate.json').write_text(json.dumps({'status':'compiled-unqualified','source_commit':sys.argv[2],'source_tag':sys.argv[3],'config_sha256':'adbc70ab5e89213ba00594b12d25e09bdf8bb1ed3c252d7449326bb14c22963b','jobs':2,'memory_max_bytes':8589934592,'build_timeout_seconds':2700,'qualification':'Linux boot/vsock/block smoke and Android boot/display/checkpoint still required'},indent=2)+'\n')
PY
echo "Candidate built: $run/output/vmlinux (not installed or qualified)"
