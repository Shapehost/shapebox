#!/usr/bin/env bash
# Daemonless acquisition only. Does not execute the downloaded image.
set -euo pipefail
umask 077
base=/var/lib/agents-cloud/android-imports
manifest_digest=sha256:11d58a64bfbde2253d1cce81bff409ff58174980222d1bada232d9ef59181191
config_digest=sha256:639792975c26fa2920562c5b8dfbb808405f4a6ecce8fb65005e07b484d4d392
[[ $EUID == 0 && $(uname -m) == x86_64 ]] || { echo 'Requires isolated lab root x86_64' >&2; exit 1; }
lab_identity="$(hostname):$(tr '[:upper:]' '[:lower:]' < /sys/class/dmi/id/product_uuid)"
case "$lab_identity" in
  agents-cloud-m0-01:7d884427-4524-4109-a73b-fc847229a72d|agents-cloud-m0-02:cb9d447f-5fc1-4e42-9358-4db0d7925d83) ;;
  *) echo 'Wrong isolated lab hostname/SMBIOS UUID' >&2; exit 1 ;;
esac
if [[ ${1:-} != --worker ]]; then
  [[ $# == 0 ]] || exit 1
  for tool in skopeo systemd-run python3 sha256sum; do command -v "$tool" >/dev/null; done
  [[ $(findmnt -n -o TARGET -T /var/lib/agents-cloud) == /var/lib/agents-cloud ]]
  [[ $(df -Pk /var/lib/agents-cloud | awk 'NR==2 {print $4}') -ge 16777216 ]] || { echo 'Requires 16GiB free lab data disk'; exit 1; }
  mkdir -p "$base"
  run=$(mktemp -d "$base/redroid14-XXXXXXXX")
  cp -- "$(readlink -f "$0")" "$run/acquire-script.sh"
  echo "Acquisition directory: $run"
  exec systemd-run --unit="agents-cloud-image-${run##*-}" --wait --pipe --collect \
    -p MemoryMax=2G -p MemorySwapMax=0 -p CPUQuota=100% -p TasksMax=128 \
    -p RuntimeMaxSec=1200 -p KillMode=control-group \
    /bin/bash "$run/acquire-script.sh" --worker "$run"
fi
[[ $# == 2 && $2 == "$base"/redroid14-* && -d $2 ]] || exit 1
cd "$2"
exec > >(tee acquisition.log) 2>&1
trap 'rc=$?; printf "%s\n" "$rc" > exit-code' EXIT
# Bash reports this limit in KiB on Linux: maximum 4GiB per regular output file.
ulimit -f 4194304
printf '{"auths":{}}\n' > auth.json
skopeo --version > skopeo-version.txt
skopeo inspect --authfile auth.json --raw "docker://docker.io/redroid/redroid@$manifest_digest" > registry-manifest.json
python3 - "$manifest_digest" "$config_digest" <<'PY'
import hashlib,json,pathlib,sys
p=pathlib.Path('registry-manifest.json'); b=p.read_bytes()
# Some client versions append a display newline; preserve only verified source bytes.
if 'sha256:'+hashlib.sha256(b).hexdigest()!=sys.argv[1]: b=b.removesuffix(b'\n')
assert 'sha256:'+hashlib.sha256(b).hexdigest()==sys.argv[1], 'Registry manifest hash mismatch'
m=json.loads(b); assert m['config']['digest']==sys.argv[2]
assert sum(x['size'] for x in m['layers'])==873334931
p.write_bytes(b)
PY
skopeo copy --authfile auth.json --override-os linux --override-arch amd64 \
  "docker://docker.io/redroid/redroid@$manifest_digest" \
  docker-archive:redroid14.tar:redroid-m0:14-pinned
python3 - "$manifest_digest" "$config_digest" <<'PY'
import hashlib,json,pathlib,sys,tarfile
with tarfile.open('redroid14.tar','r:') as t:
 def read_small(name):
  m=t.getmember(name); assert m.isfile() and m.size<=1048576
  return t.extractfile(m).read()
 m=json.loads(read_small('manifest.json')); assert len(m)==1
 b=read_small(m[0]['Config'])
 assert 'sha256:'+hashlib.sha256(b).hexdigest()==sys.argv[2], 'Archive image config mismatch'
 c=json.loads(b); assert c['architecture']=='amd64' and c['os']=='linux'
 assert len(m[0]['Layers'])==len(c['rootfs']['diff_ids'])==1
pathlib.Path('acquisition.json').write_text(json.dumps({'registry_manifest_digest':sys.argv[1],'expected_loaded_image_id':sys.argv[2],'platform':'linux/amd64','archive':'redroid14.tar','status':'acquired-not-executed'},indent=2)+'\n')
PY
sha256sum registry-manifest.json redroid14.tar acquire-script.sh > SHA256SUMS
echo "Verified offline archive in $2; load inside microVM and require image ID $config_digest"
