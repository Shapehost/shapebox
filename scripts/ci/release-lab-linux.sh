#!/usr/bin/env bash
# One ephemeral Linux VM. No artifact upload, signing authority or VM dispatch.
set -euo pipefail
umask 077
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
[[ $(uname -sm) == 'Linux x86_64' && $(git rev-parse HEAD) == "$REV" ]]
[[ -z $(git status --porcelain --ignored) ]]
root=$(mktemp -d "$HOME/shapebox-release.XXXXXXXX")
# Compare an exact checkout copy against the reviewed Git objects.
# Keep the node observer separate from the 19-file release package.
observer="$root/observer"
mkdir "$observer"
python3 -IB scripts/lab/android_observer_inventory.py --rev "$REV" >"$root/observer-inventory.json"
observer_pin=$(sha256sum "$root/observer-inventory.json" | cut -d' ' -f1)
for module in android_acceptance_observer runtime_ownership_fixture android_persistent_acceptance android_smoke boot_smoke checkpoint_smoke lab_identity network; do
  install -m 0400 "scripts/lab/$module.py" "$observer/"
done
chmod 0500 "$observer"
python3 -IB scripts/lab/android_observer_inventory.py --rev "$REV" --stage "$observer" --inventory-sha256 "$observer_pin"
printf 'Verified eight Android observer files for %s inventory %s\n' "$REV" "$observer_pin"
image=mirror.gcr.io/library/golang:1.27.3@sha256:e519d3b0a5b285e5aa53ab9eef02bc6bbb9cb04608389b743a136a9ce75f0d1e
docker pull "$image"
docker tag "$image" golang:1.27.3
container=$(docker create "$image")
trap 'docker rm "$container" >/dev/null' EXIT
docker cp "$container:/usr/local/go" "$root/go"
export GOTOOLCHAIN=local
export PATH="$root/go/bin:$PATH"
test "$(go version)" = 'go version go1.27.3 linux/amd64'
day=$(date -u +%Y%m%d)
common=(--rev "$REV" --day "$day" --linux-go "$root/go/bin/go")
build=(python3 -IB scripts/lab/release_n_build.py)
source_args=(--checkout "$PWD" --key-mode disposable-lab)
"${build[@]}" build --tools "$root" "${source_args[@]}" "${common[@]}" >"$root/record"
pin=$(sha256sum "$root/record" | cut -d' ' -f1)
common+=(--record-sha256 "$pin")
"${build[@]}" check --tools "$root" "${source_args[@]}" "${common[@]}" >"$root/recheck"
cmp "$root/record" "$root/recheck"
# Rehearse Linux retention in a fresh private root. No worktree,
# container output tar, build caches or extra files cross this boundary.
release=release-n-${REV:0:8}-$day
base=shapebox-v0.0.0-lab+m5.${REV:0:8}-linux-amd64
dest="$root/retained/$release"
mkdir -p "$root/retained"
mkdir "$dest"
(
  cd "$root/$release"
  files=(release-n-build.json release-signing-test.pub.pem tools/shapebox-linux-amd64
    build-{a,b}.result.json upgrade-check-dry.txt guest-bootstrap reboot-inventory-inspect
    build.sh src.pack migrations.json build-{a,b}/"$base".{tar.gz,manifest.json,manifest.sig,shapebox})
  [[ ${#files[@]} == 19 ]]
  printf '%s\n' "${files[@]}" | LC_ALL=C sort | xargs sha256sum >"$root/sender.sums"
  cp --parents --no-dereference -- "${files[@]}" "$dest/"
)
transfer=(python3 -IB scripts/lab/release_n_transfer.py --release "$dest" --rev "$REV" --record-sha256 "$pin")
"${transfer[@]}" | cmp - "$root/sender.sums"
touch "$dest/tools/unexpected"
if "${transfer[@]}" >"$root/refused" 2>"$root/reason"; then
  echo 'unexpected transfer entry accepted' >&2
  exit 1
else
  test "$?" -eq 2
fi
grep -Fxq 'transfer refused: unexpected transfer contents' "$root/reason"
test ! -s "$root/refused"
rm "$dest/tools/unexpected"
echo 'Verified transfer against GNU sha256sum and refused an extra file'
common+=(--tools "$root/retained")
"${build[@]}" check "${source_args[@]}" "${common[@]}" >"$root/relocated"
cmp "$root/record" "$root/relocated"
echo 'Relocated Linux release verified against original stdout (19 files)'
# Synthetic path map only. This exercises the real Linux verifier against
# the copied artifacts and makes no claim about an installed DR host.
observation=$(mktemp -d /tmp/shapebox-identity.XXXXXXXX)
python3 -IB - "$root" "$observation" <<'PYTHON'
import json
from pathlib import Path
import sys
root = Path(sys.argv[1])
files = json.loads((root / 'record').read_bytes())['manifest_files']
identities = {'/opt/shapebox/bin/' + name: files['bin/' + name]
              for name in ('control-plane', 'control-plane-recovery', 'shapebox')}
(Path(sys.argv[2]) / 'identity.json').write_text(json.dumps({'release_sha256': identities}))
PYTHON
python3 -IB scripts/lab/release_n_dr_review.py "${common[@]}" --observation-dir "$observation" >"$root/dr-review"
rm "$observation/identity.json"
rmdir "$observation"
echo 'Linux verifier accepted the synthetic recovery identity map'
mkdir "$root/stage"
python3 -IB scripts/lab/release_n_extract.py "${common[@]}" \
  --guest-agent-out "$root/stage/guest-agent" | tee "$root/extraction"
bootstrap="$dest/guest-bootstrap"
initrd="$root/stage/initrd"
python3 -IB scripts/lab/build-guest-initramfs.py "$bootstrap" "$initrd" | tee "$root/encoding"
# Read the archive with an independent implementation, without writing
# members to disk or running either guest program.
if ! command -v cpio >/dev/null; then
  sudo apt-get update -qq
  sudo apt-get install -y --no-install-recommends cpio
fi
printf '%s\n' dev proc newroot init >"$root/expected"
cpio -it --quiet <"$initrd" | cmp - "$root/expected"
cpio -i --quiet --to-stdout init <"$initrd" | cmp - "$bootstrap"
builder=(python3 -IB scripts/lab/android_disposable_builder.py)
common+=(--directory "$root/plan")
"${builder[@]}" prepare "${common[@]}" >"$root/receipt"
plan=$(python3 -IB -c 'import json,sys; print(json.load(sys.stdin)["plan_sha256"])' <"$root/receipt")
"${builder[@]}" verify "${common[@]}" --plan-sha256 "$plan" >"$root/replay"
cmp "$root/receipt" "$root/replay"
receipt_pin=$(sha256sum "$root/receipt" | cut -d' ' -f1)
python3 -IB scripts/lab/android_handoff.py --rev "$REV" --record "$root/record" \
  --record-sha256 "$pin" --receipt "$root/receipt" --receipt-sha256 "$receipt_pin" \
  --out "$root/reproduced"
for file in plan.json build-android-disposable.sh; do
  cmp "$root/plan/$file" "$root/reproduced/$file"
done
echo 'Both disposable builder files reproduced from pinned stdout'
python3 -IB - "$root" <<'PYTHON'
import hashlib
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])
record = json.loads((root / 'record').read_bytes())
encoding = json.loads((root / 'encoding').read_bytes())
extraction = json.loads((root / 'extraction').read_bytes())
inputs = json.loads((root / 'plan/plan.json').read_bytes())['inputs']


def digest(name):
    with (root / 'stage' / name).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


agent = digest('guest-agent')
if not (agent == extraction['guest_agent_sha256'] == record['manifest_files']['bin/guest-agent']
        == inputs['/root/android-build/guest-agent']):
    sys.exit('guest agent differs from the release or disposable plan')
if encoding['bootstrap_sha256'] != record['guest_bootstrap_sha256'] or encoding['initrd_sha256'] != digest('initrd'):
    sys.exit('restore initrd differs from release bootstrap or encoder receipt')
print('verified guest_agent_sha256=' + agent)
PYTHON
printf 'revision=%s record_sha256=%s plan_sha256=%s\n' "$REV" "$pin" "$plan"

# Independent readback against an unmounted ext4 fixture. This is not
# an Android build. Only the release guest agent is copied into it.
mkdir -p "$root/fixture/usr/local/bin"
install -m 0755 "$root/stage/guest-agent" "$root/fixture/usr/local/bin/guest-agent"
disk="$root/fixture.ext4"
truncate -s 4G "$disk"
/usr/sbin/mkfs.ext4 -q -F -d "$root/fixture" "$disk"
disk_pin=$(sha256sum "$disk" | cut -d' ' -f1)
agent_pin=$(sha256sum "$root/stage/guest-agent" | cut -d' ' -f1)
readback=(python3 -IB scripts/lab/android_agent_readback.py --root "$disk" --root-sha256 "$disk_pin")
"${readback[@]}" --agent-sha256 "$agent_pin" >"$root/readback"
python3 -IB - "$root/readback" "$disk_pin" "$agent_pin" <<'PYTHON'
import json
from pathlib import Path
import sys
result = json.loads(Path(sys.argv[1]).read_bytes())
if result != dict(root_sha256=sys.argv[2], guest_agent_sha256=sys.argv[3], qualified=False) or result['qualified'] is not False:
    sys.exit('unexpected ext4 readback result')
PYTHON
if "${readback[@]}" --agent-sha256 "$(printf '%064d' 0)" >"$root/rejected"; then
  echo 'incorrect guest agent accepted' >&2
  exit 1
else
  test "$?" -eq 2
fi
test ! -s "$root/rejected"
rm "$disk"
echo 'Verified release agent in offline ext4 fixture and rejected wrong agent digest'

# Exercise a real stamped driver without a target, password or client state.
CGO_ENABLED=0 go build -mod=readonly -buildvcs=true -trimpath -o "$root/driver" ./cmd/android-acceptance
python3 -IB - "$root" "$REV" <<'PYTHON'
import hashlib
import json
from pathlib import Path
import subprocess
import sys

root, rev = Path(sys.argv[1]), sys.argv[2]
probe = root / 'fixture-probe'
probe.write_bytes(b'probe')
pin = hashlib.sha256(probe.read_bytes()).hexdigest()
cfg = root / 'driver-config'
cfg.write_text(json.dumps(dict(origin='https://cp.invalid', project='p1', template_id='t1',
    apk=str(probe), apk_sha256=pin, observer=str(probe), observer_sha256=pin, cycles=2,
    operator_email='op@example.test', foreign_email='foreign@example.test',
    external_adb_targets=['192.0.2.10:5555','192.0.2.10:5037','[2001:db8::10]:5555','[2001:db8::10]:5037'])))
receipt = root / 'driver-receipt'
qualification = root / 'driver-qualification'
receipt_pin = hashlib.sha256(b'synthetic qualification').hexdigest()
compared = dict(scope='offline-android-qualification-comparison', applicable=False,
                capture_sha256=hashlib.sha256(b'capture').hexdigest(), initrd_sha256=hashlib.sha256(b'initrd').hexdigest(),
                receipt_sha256=receipt_pin, review_sha256=pin,
                target_sha256=hashlib.sha256(b'android-target-v1\n'+b'a'*32+b'\n'+b'b'*64+b'\n').hexdigest())
foreign = ('1' if rev[0] == '0' else '0') + rev[1:]
for case in ('development', 'substitute_probe', 'revision', 'scope', 'applicable', 'review', 'receipt', 'target', 'comparison_pin', 'receipt_pin', 'missing'):
    doc = dict(version=1, rev=foreign if case == 'revision' else rev, cycles=2, qualified=False, control_plane_sha256=pin,
               data_disk_sha256=pin, guest_agent_sha256=pin, root_sha256=pin, review_sha256=pin)
    receipt.write_text(json.dumps(doc, sort_keys=True, separators=(',', ':')) + '\n')
    changes = {'target': dict(target_sha256='invalid'), 'scope': dict(scope='other'), 'applicable': dict(applicable=True),
               'review': dict(review_sha256=receipt_pin), 'receipt': dict(receipt_sha256=pin)}
    qualification.write_text(json.dumps(dict(compared, **changes.get(case, {})), sort_keys=True) + '\n')
    comparison_pin = hashlib.sha256(qualification.read_bytes()).hexdigest()
    extra = [] if case == 'missing' else [
        '--qualification-review', qualification,
        '--qualification-review-sha256', pin if case == 'comparison_pin' else comparison_pin,
        '--qualification-receipt-sha256', pin if case == 'receipt_pin' else receipt_pin]
    state, out = root / 'driver-state', root / 'driver-output'
    args = [root / 'driver', '--config', cfg, '--state-dir', state, '--output', out]
    if case != 'development':
        args.extend(['--release-readback', receipt, '--review-sha256', pin, '--release-readback-sha256',
                     hashlib.sha256(receipt.read_bytes()).hexdigest(), *extra])
    p = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
    expected = {'development': b'standard input must hold exactly two lines: operator password, foreign password',
                'substitute_probe': b'Android launcher APK differs from the reviewed acceptance bundle',
                'revision': b'Android release readback does not match review, driver or cycle budget'}.get(case, b'Android qualification comparison does not match release review or receipt')
    if p.returncode != 1 or p.stderr != b'android-acceptance: ' + expected + b'\n' or p.stdout or state.exists() or out.exists():
        sys.exit('unexpected release binding result for ' + case + ': ' + repr(p.stderr[:256]))
print('Verified driver revision and qualification checks, refused the synthetic launcher before login')
PYTHON

# Recheck the staged files after the negative probes. Publish only identities.
[[ $(git rev-parse HEAD) == "$REV" && -z $(git status --porcelain --ignored) ]]
python3 -IB scripts/lab/android_observer_inventory.py --rev "$REV" --stage "$observer" --inventory-sha256 "$observer_pin"
python3 -IB - "$root" "$REV" "$pin" "$observer_pin" <<'PYTHON'
import hashlib
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])
record = (root / 'record').read_bytes()
inventory = (root / 'observer-inventory.json').read_bytes()
if (hashlib.sha256(record).hexdigest() != sys.argv[3]
        or hashlib.sha256(inventory).hexdigest() != sys.argv[4]):
    raise SystemExit('release or observer inventory changed')
files = json.loads(record)['manifest_files']
pins = {'revision': sys.argv[2], 'record_sha256': sys.argv[3], 'inventory_sha256': sys.argv[4],
        'control_plane_sha256': files['bin/control-plane'], 'guest_agent_sha256': files['bin/guest-agent']}
for name, path in [('driver', root / 'driver'),
                   ('observer', root / 'observer/android_acceptance_observer.py'),
                   ('inventory_tool', Path('scripts/lab/android_observer_inventory.py'))]:
    with path.open('rb') as stream:
        pins[name + '_sha256'] = hashlib.file_digest(stream, 'sha256').hexdigest()
print('Disposable Android inputs', json.dumps(pins, sort_keys=True))
PYTHON

# One-time provenance migration comparison. Only the hosted review branch
# needs the historical Git objects. Keep the checkout and release untouched.
if [[ ${GITHUB_HEAD_REF:-} == codex/completion-556 ]]; then
  python3 -IB - "$root" <<'PYTHON'
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

base = 'aa529424173d9920a8e1d1ab8989f1d0b34eedb6'
package = Path('internal/releasebuild')
historical = {
    'supplychain.go': '0e01d0e32c8cf5739134ca72efea8c364fb011a96082534fef3f5d979c879df0',
    'build_test.go': '44f87920cc773910cc481c865937a612c80baf18d71898b9cc52361059330fb1',
    'build_compat_golden_test.go': 'd8a1637fbd1d36103528e92d20b07a18bfafa2f9344d77b7ff87f88db3737452',
}
test = 'TestBuildWithoutCompatIsByteIdenticalToPreU1'
with tempfile.TemporaryDirectory(dir=sys.argv[1]) as tmp:
    overlay = Path(tmp) / 'overlay.json'
    replacements = {}
    for name, digest in historical.items():
        data = subprocess.check_output(['git', '--no-replace-objects', 'show', f'{base}:{package / name}'])
        if hashlib.sha256(data).hexdigest() != digest:
            raise SystemExit('historical fixture input mismatch')
        target = Path(tmp) / name
        target.write_bytes(data)
        replacements[name] = str(target)
    for label, names in [('original', historical), ('updated fixture only', ['supplychain.go']), ('current', [])]:
        args = ['go', 'test', '-count=1', '-v', '-timeout=2m', '-run', '^' + test + '$']
        if names:
            overlay.write_text(json.dumps({'Replace': {str((package / n).resolve()): replacements[n] for n in names}}))
            args.append('-overlay=' + str(overlay))
        result = subprocess.run([*args, './' + str(package)], stdout=subprocess.PIPE, text=True)
        print(label, result.stdout, flush=True)
        result.check_returncode()
        if '--- PASS: ' + test + ' (' not in result.stdout:
            raise SystemExit('golden test did not run')
PYTHON
fi
