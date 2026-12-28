#!/usr/bin/env bash
# One ephemeral Linux VM. No artifact upload, signing authority or VM dispatch.
set -euo pipefail
umask 077
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
[[ $(uname -sm) == 'Linux x86_64' && $(git rev-parse HEAD) == "$REV" ]]
[[ -z $(git status --porcelain --ignored) ]]
root=$(mktemp -d "$HOME/shapebox-release.XXXXXXXX")
image=mirror.gcr.io/library/golang:1.27.3@sha256:e519d3b0a5b285e5aa53ab9eef02bc6bbb9cb04608389b743a136a9ce75f0d1e
docker pull "$image"
docker tag "$image" golang:1.27.3
container=$(docker create "$image")
trap 'docker rm "$container" >/dev/null' EXIT
docker cp "$container:/usr/local/go" "$root/go"
export PATH="$root/go/bin:$PATH"
test "$(go version)" = 'go version go1.27.3 linux/amd64'
common=(--tools "$root" --rev "$REV" --day "$(date -u +%Y%m%d)" --linux-go "$root/go/bin/go")
build=(python3 -IB scripts/lab/release_n_build.py)
source_args=(--checkout "$PWD" --key-mode disposable-lab)
"${build[@]}" build "${source_args[@]}" "${common[@]}" >"$root/record"
pin=$(sha256sum "$root/record" | cut -d' ' -f1)
common+=(--record-sha256 "$pin")
"${build[@]}" check "${source_args[@]}" "${common[@]}" >"$root/recheck"
cmp "$root/record" "$root/recheck"
python3 -IB scripts/lab/release_n_extract.py "${common[@]}"
builder=(python3 -IB scripts/lab/android_disposable_builder.py)
common+=(--directory "$root/plan")
"${builder[@]}" prepare "${common[@]}" >"$root/receipt"
plan=$(python3 -IB -c 'import json,sys; print(json.load(sys.stdin)["plan_sha256"])' <"$root/receipt")
"${builder[@]}" verify "${common[@]}" --plan-sha256 "$plan" >"$root/replay"
cmp "$root/receipt" "$root/replay"
printf 'revision=%s record_sha256=%s plan_sha256=%s\n' "$REV" "$pin" "$plan"
