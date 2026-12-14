#!/usr/bin/env bash
# End-to-end test in the pinned Linux AMD64 Go container. No distribution.
set -euo pipefail
umask 077
[[ $(uname -sm) == 'Linux x86_64' ]]
work=$(mktemp -d /root/release-test.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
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
    --signing-key-file "$work/key" --version "$version" > "$work/result"
rm "$work/key"
auth=(--trusted-key "$work/pub" --manifest "$base.manifest.json" --signature "$base.manifest.sig")
python3 -IB scripts/release/verify-bootstrap-v4.py "${auth[@]}" \
    --companion "$base.shapebox" --version "$version" --openssl /usr/bin/openssl
chmod 700 "$base.shapebox"
args=("${auth[@]}" --archive "$base.tar.gz" --os linux --arch amd64)
"$base.shapebox" release verify "${args[@]}" --version "$version" > "$work/verify"
if "$base.shapebox" release extract "${args[@]}" --version v0.0.0-wrong \
    --destination "$work/tree" 2>"$work/error"; then
    echo 'Wrong version extracted' >&2
    exit 1
fi
grep -q 'invalid release artifact' "$work/error"
[[ ! -e $work/tree && ! -L $work/tree ]]
"$base.shapebox" release extract "${args[@]}" --version "$version" \
    --destination "$work/tree" > "$work/extract"
cmp "$base.shapebox" "$work/tree/bin/shapebox"
cmp LICENSE "$work/tree/LICENSE"
cmp NOTICE "$work/tree/NOTICE"
sha256sum "$base.shapebox" "$base.tar.gz" "$work/verify" "$work/extract"
