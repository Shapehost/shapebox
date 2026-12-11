#!/bin/bash
# R8 P4 confirmation, step 1: build the format-4 release from a clean clone of the commit under test,
# with a disposable Ed25519 lab test key, in a golang:1.27.3 container. Run as root on the lab host.
set -euo pipefail
commit=8c11f9920d8cffe07971a1372f3f9971ba318725
work=/root/r8p4
test ! -e "$work/src"
git clone -q https://github.com/Shapehost/shapebox.git "$work/src"
git -C "$work/src" checkout -q --detach "$commit"
test "$(git -C "$work/src" rev-parse HEAD)" = "$commit"
test -z "$(git -C "$work/src" status --porcelain)"
for m in $(git -C "$work/src" log --merges --format='%H %s' -n 60 | awk '/Merge pull request #(1034|1037|1038|1040|1044) /{print $1}'); do
  git -C "$work/src" merge-base --is-ancestor "$m" HEAD && echo "ancestor: $(git -C "$work/src" log -1 --format='%h %s' "$m")"
done
install -d -m 0700 "$work/key" "$work/out-parent"
openssl genpkey -algorithm ed25519 -out "$work/key/lab-test-key.pem"
openssl pkey -in "$work/key/lab-test-key.pem" -pubout -out "$work/publisher.pem"
docker run --rm -v "$work/src:/src:ro" -v "$work/key:/key:ro" -v "$work/out-parent:/out" \
  -v ac-ci-gomod:/go/pkg/mod -v ac-ci-gocache:/root/.cache/go-build -w /src golang:1.27.3 \
  sh -c 'go version && go build -o /tmp/release-build ./cmd/release-build && /tmp/release-build --repository /src --output /out/release-out --version v0.0.0-drill.1 --signing-key-file /key/lab-test-key.pem'
ls -l "$work/out-parent/release-out"
