#!/usr/bin/env bash
# End-to-end test in the pinned Linux AMD64 Go container. No distribution.
set -euo pipefail
umask 077
[[ $# == 0 || ( $# == 1 && $1 == --record && -n ${GITHUB_OUTPUT:-} ) ]]
[[ $(uname -sm) == 'Linux x86_64' ]]
work=$(mktemp -d /root/release-test.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
commit=$(git rev-parse HEAD)
version=v0.0.0-ci
base=$work/out/shapebox-$version-linux-amd64

# Verification can fetch transitive go.mod files that vet never needed.
# Finish that step before disabling lookups and generating the test key.
if [[ ${SHAPEBOX_REPEAT_RELEASE:-false} == true ]]; then
    go mod verify
    git diff --exit-code HEAD -- go.mod go.sum
fi

# release-build removes GO* variables. Reuse the job's downloaded modules
# with the network disabled for Go lookups, including nested go list calls.
export CI_MODULES=$(go env GOMODCACHE)
export GOPROXY=off
unset CI_BUILD_CACHE
if [[ $# == 1 ]]; then
    CI_BUILD_CACHE=$(go env GOCACHE)
    export CI_BUILD_CACHE
fi
cat > "$work/go-offline" <<'WRAPPER'
#!/bin/sh
export GOMODCACHE="$CI_MODULES" GOPROXY=off
if [ -n "${CI_BUILD_CACHE:-}" ]; then export GOCACHE="$CI_BUILD_CACHE"; fi
exec go "$@"
WRAPPER
chmod 700 "$work/go-offline"
openssl genpkey -algorithm ed25519 -out "$work/key"
openssl pkey -in "$work/key" -pubout -out "$work/publisher.pem"
review=()
build_release() {
    go run ./cmd/release-build --go "$work/go-offline" --output "$work/$1" \
        --compat scripts/ci/testdata/compat.json --signing-key-file "$work/key" --version "$version" "${review[@]}" > "$work/$1.result"
}
case ${SHAPEBOX_REPEAT_RELEASE:-false} in
    true)
        # The builder strips GO* variables. The wrapper must also select
        # the new cache for each nested go build and go list.
        for pass in out repeat; do
            if [[ $pass == repeat ]]; then
                # Exercise the reviewed signing path with the disposable
                # publisher and first build. This is a same-job rehearsal.
                archive=$(sha256sum "$base.tar.gz")
                publisher=$(openssl pkey -pubin -in "$work/publisher.pem" -outform DER | sha256sum)
                review=(--expected-source-commit "$commit" --expected-archive-sha256 "${archive%% *}"
                        --expected-key-id "${publisher%% *}")
            fi
            mkdir "$work/$pass.cache"
            GOCACHE="$work/$pass.cache" CI_BUILD_CACHE="$work/$pass.cache" build_release "$pass"
        done
        ;;
    false) build_release out ;;
    *) exit 1 ;;
esac
rm "$work/key"
if [[ ${SHAPEBOX_REPEAT_RELEASE:-false} == true ]]; then
    for suffix in shapebox tar.gz manifest.json manifest.sig; do
        cmp "$base.$suffix" "$work/repeat/${base##*/}.$suffix"
    done
    echo 'Two fresh Go caches produced identical companion, archive, manifest and signature'
fi
auth=(--trusted-key "$work/publisher.pem" --manifest "$base.manifest.json" --signature "$base.manifest.sig")
python3 -IB scripts/release/verify-bootstrap-v4.py "${auth[@]}" \
    --companion "$base.shapebox" --version "$version" --openssl /usr/bin/openssl
# Check format isolation before exercising the README with a fresh
# non-executable copy. Both tests use the same disposable publisher key.
bootstrap_tests=(RealBuild.test_format_four_build_verifies_with_v4_only
                 RealBuild.test_readme_extracts_verified_companion)
HOME="$work" SHAPEBOX_TEST_OPENSSL=/usr/bin/openssl \
    SHAPEBOX_TEST_RELEASE_DIR="$work/out" SHAPEBOX_TEST_RELEASE_KEY="$work/publisher.pem" \
    SHAPEBOX_TEST_EXECUTE_COMPANION=1 \
    python3 -IB scripts/release/test_verify_bootstrap_v4.py -v \
    "${bootstrap_tests[@]}" 2>&1 | tee "$work/bootstrap-tests"
# Skips change the summary. Python 3.11 also added the method to the
# parenthesized test name in verbose output.
grep -Fxq 'OK' "$work/bootstrap-tests"
for test_name in "${bootstrap_tests[@]}"; do
    method=${test_name#RealBuild.}
    grep -Fxq -e "$method (__main__.RealBuild) ... ok" \
        -e "$method (__main__.$test_name) ... ok" "$work/bootstrap-tests"
done
chmod 700 "$base.shapebox"
# Rehearse the verifier interface with this job's own candidate.
archive=$(sha256sum "$base.tar.gz")
pins=(--expected-source-commit "$commit" --expected-archive-sha256 "${archive%% *}")
other=$(sha256sum "$base.manifest.json")
wrong_pins=(--expected-source-commit "$commit" --expected-archive-sha256 "${other%% *}")
args=("${auth[@]}" --archive "$base.tar.gz" --os linux --arch amd64)
mkdir "$work/scratch"
tree=$work/scratch/tree
shopt -s dotglob nullglob
floor_error='release_below_security_floor: release security epoch 0 is below the required minimum 1'
expect_refusal() {
    local operation=$1 reason=$2 status=0
    shift 2
    "$base.shapebox" release "$operation" "$@" > "$work/refused" 2> "$work/error" || status=$?
    [[ $status == 1 && ! -s $work/refused ]]
    printf 'release %s failed: %s\n' "$operation" "$reason" | cmp - "$work/error"
}
for op in verify extract; do
    extra=()
    if [[ $op == extract ]]; then extra=(--destination "$tree"); fi
    expect_refusal "$op" 'invalid release artifact' "${args[@]}" --version v0.0.0-wrong "${extra[@]}"
    expect_refusal "$op" 'invalid release artifact' "${args[@]}" --version "$version" "${wrong_pins[@]}" "${extra[@]}"
    entries=("$work/scratch"/*)
    [[ ${#entries[@]} == 0 ]]
    expect_refusal "$op" "$floor_error" "${args[@]}" --version "$version" --min-security-epoch 1 "${extra[@]}"
    entries=("$work/scratch"/*)
    [[ ${#entries[@]} == 0 ]]
done
"$base.shapebox" release verify "${args[@]}" "${pins[@]}" --version "$version" > "$work/verify"
"$base.shapebox" release extract "${args[@]}" "${pins[@]}" --version "$version" \
    --destination "$tree" > "$work/extract"
entries=("$work/scratch"/*)
[[ ${#entries[@]} == 1 && ${entries[0]} == "$tree" ]]
# Stage only the signed documents. Keep the receipt and trust inputs outside.
metadata=$work/metadata
mkdir -p "$metadata/sbom" "$metadata/share/shapebox"
cp "$tree"/{LICENSE,NOTICE,THIRD_PARTY_NOTICES} "$metadata/"
cp "$tree"/sbom/*.spdx.json "$metadata/sbom/"
cp "$tree/share/shapebox/compat.json" "$metadata/share/shapebox/"
documents=("${auth[@]}" --metadata-dir "$metadata" --version "$version" --os linux --arch amd64)
expect_refusal verify-metadata 'invalid release artifact' "${documents[@]}" "${wrong_pins[@]}"
"$base.shapebox" release verify-metadata "${documents[@]}" "${pins[@]}" > "$work/verify-metadata"
expect_refusal verify-metadata "$floor_error" "${documents[@]}" --min-security-epoch 1
# A same-size document substitution must fail before the floor comparison.
python3 -IB - "$metadata/NOTICE" <<'PYTHON'
import sys
with open(sys.argv[1], 'r+b') as notice:
    byte = notice.read(1)[0]
    notice.seek(0)
    notice.write(bytes([byte ^ 1]))
PYTHON
expect_refusal verify-metadata 'invalid release artifact' "${documents[@]}"
expect_refusal verify-metadata 'invalid release artifact' "${documents[@]}" --min-security-epoch 1
python3 -IB scripts/ci/check_release_extract.py --manifest "$base.manifest.json" \
    --signature "$base.manifest.sig" --metadata-receipt "$work/verify-metadata" \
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
    "$work/verify" "$work/extract" "$work/verify-metadata"
if [[ $# == 1 ]]; then
    record=$(python3 -IB scripts/ci/release_reproduction.py record "$base" "$commit")
    printf 'record=%s\n' "$record" >> "$GITHUB_OUTPUT"
fi
