#!/usr/bin/env bash
# End-to-end test in the pinned Linux AMD64 Go container. No distribution.
set -euo pipefail
umask 077
[[ $(uname -sm) == 'Linux x86_64' ]]
work=$(mktemp -d /root/release-test.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
commit=$(git rev-parse HEAD)
version=v0.0.0-ci
base=$work/out/shapebox-$version-linux-amd64

# release-build removes GO* variables. Reuse the job's downloaded modules
# with the network disabled for Go lookups, including nested go list calls.
export CI_MODULES=$(go env GOMODCACHE)
export GOPROXY=off
cat > "$work/go-offline" <<'WRAPPER'
#!/bin/sh
export GOMODCACHE="$CI_MODULES" GOPROXY=off
exec go "$@"
WRAPPER
chmod 700 "$work/go-offline"
openssl genpkey -algorithm ed25519 -out "$work/key"
openssl pkey -in "$work/key" -pubout -out "$work/pub"
go run ./cmd/release-build --go "$work/go-offline" --output "$work/out" \
    --compat scripts/ci/testdata/compat.json --signing-key-file "$work/key" --version "$version" > "$work/result"
rm "$work/key"
auth=(--trusted-key "$work/pub" --manifest "$base.manifest.json" --signature "$base.manifest.sig")
python3 -IB scripts/release/verify-bootstrap-v4.py "${auth[@]}" \
    --companion "$base.shapebox" --version "$version" --openssl /usr/bin/openssl
# Exercise the published shell chain with a fresh non-executable copy.
# A unittest skip must not count as a native extraction.
HOME="$work" SHAPEBOX_TEST_OPENSSL=/usr/bin/openssl \
    SHAPEBOX_TEST_RELEASE_DIR="$work/out" SHAPEBOX_TEST_RELEASE_KEY="$work/pub" \
    SHAPEBOX_TEST_EXECUTE_COMPANION=1 \
    python3 -IB scripts/release/test_verify_bootstrap_v4.py -v \
    RealBuild.test_readme_extracts_verified_companion 2>&1 | tee "$work/readme-test"
grep -Fxq 'OK' "$work/readme-test"
chmod 700 "$base.shapebox"
args=("${auth[@]}" --archive "$base.tar.gz" --os linux --arch amd64)
mkdir "$work/scratch"
tree=$work/scratch/tree
shopt -s dotglob nullglob
for op in verify extract; do
    extra=()
    if [[ $op == extract ]]; then extra=(--destination "$tree"); fi
    status=0
    "$base.shapebox" release "$op" "${args[@]}" --version v0.0.0-wrong "${extra[@]}" \
        > "$work/refused" 2> "$work/error" || status=$?
    [[ $status == 1 && ! -s $work/refused ]]
    grep -Fxq "release $op failed: invalid release artifact" "$work/error"
    entries=("$work/scratch"/*)
    [[ ${#entries[@]} == 0 ]]
done
"$base.shapebox" release verify "${args[@]}" --version "$version" > "$work/verify"
"$base.shapebox" release extract "${args[@]}" --version "$version" \
    --destination "$tree" > "$work/extract"
entries=("$work/scratch"/*)
[[ ${#entries[@]} == 1 && ${entries[0]} == "$tree" ]]
python3 -IB scripts/ci/check_release_extract.py --manifest "$base.manifest.json" \
    --verify "$work/verify" --extract "$work/extract" --tree "$tree" \
    --go "$(command -v go)" --module-cache "$CI_MODULES" --archive "$base.tar.gz" \
    --version "$version" --commit "$commit"
cmp "$base.shapebox" "$tree/bin/shapebox"
cmp LICENSE "$tree/LICENSE"
cmp NOTICE "$tree/NOTICE"
for path in systemd/shapebox-control-plane{,-backup}.service \
    systemd/shapebox-control-plane-backup.timer sysusers.d/shapebox-control-plane.conf; do
    cmp "packaging/$path" "$tree/share/$path"
done
sha256sum "$base.shapebox" "$base.tar.gz" "$base.manifest.json" "$base.manifest.sig" \
    "$work/verify" "$work/extract"
