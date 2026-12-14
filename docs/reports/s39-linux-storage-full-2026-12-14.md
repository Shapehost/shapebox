# Storage-full recovery on SeaweedFS, 14 December 2026

**Both [opt-in tests](../testing/s3-contract-suite.md#storage-full-contract-snp-14-opt-in)
passed at `43690a7c3`.** The [test output](evidence/s39-linux-storage-full-2026-12-14.txt)
contains the skip and refusal controls, binary hashes, provider errors,
sampled filesystem use and recovery times. Each package ran on a fresh
SeaweedFS 4.53 server. Neither container recorded an out-of-memory event.

## What recovered

The [node worker](../../internal/nodeclient/publication_storage_full_integration_test.go)
used the production store with a fixture control plane and helper. After
24 filler objects of 4 MiB each, the server refused every fill size down to
1 KiB. Three worker passes retained the intent and prepared export without
a result, manifest or completion call. The first pass read the source once.
The next two were deferred with zero source reads. On the ninth worker
attempt after removing filler the original identity completed. Begin,
complete and release each ran once. The test measured 16 seconds from its
recovery timer, which starts after the initial vacuum request.

The [store test](../../internal/snapshotstore/storage_full_integration_test.go)
published raw and compressed baselines before adding 18 filler objects of
4 MiB each. Each rejected filler write returned HTTP 500 `InternalError`
and left its key absent. The new publication C left no chunks or manifest.
The manifest-only publication D also failed. Both baseline publications
restored byte-for-byte while full. A retry of publication E with two stored
chunks and one new chunk wrote 8,393,078 bytes and read 16,780,197 bytes.
Each logical chunk was 8,388,608 bytes.

Collecting the raw baseline succeeded, but C still could not publish.
After removing filler and requesting vacuum, C succeeded on attempt two
at 5 seconds and D on attempt seven at 36 seconds, measured from the
same post-vacuum timer. Both restored successfully. The test requested
another vacuum after each failed recovery attempt. Sampled use reached
98,636 KiB of 131,072 KiB in the store run. The server's write limits
can take effect while the filesystem still reports free blocks.

These times are observations from individual runs. The
[operator procedure](../runbooks/alerts.md#object-store-capacity-during-publication)
covers delayed reclaim. [SNP-14](../security/findings-register.md#snp-14)
still lacks a distinct node signal for capacity and a run on the owner's
qualified provider. No shared or remote service was involved.

## Reproduce with bounded storage

Use a populated offline Go 1.27.3 module cache on macOS ARM64 and the
pinned image already in Colima. The Linux binaries and SeaweedFS run in
the same container with only loopback, a read-only root and no capabilities.
Only the fixture binaries are mounted from the host, read-only. The server
uses a dedicated 128 MiB tmpfs. The configuration, server log and client
temporary files use a separate 128 MiB tmpfs. Each run first checks that
the test skips without opt-in and refuses TLS mode before starting the
server. Credentials are random and confined to that run. Each container
is removed on exit. Run from the repository root in Bash.

```sh
set -eu
d=$(mktemp -d "$HOME/.s39-full.XXXXXXXX")
trap 'rm -rf "$d"' EXIT
mkdir "$d/src" "$d/bin"
revision=43690a7c3e8ac218cd5c9891a2c3ff2af5c192fa
echo "$revision"
git archive "$revision" | tar -xf - -C "$d/src"
cd "$d/src"
go version
export GOPROXY=off GOMAXPROCS=2 GOOS=linux GOARCH=arm64 CGO_ENABLED=0
image=chrislusf/seaweedfs@sha256:ccad23e18639c8b98cee17e7100b95830a06077b56d8e5b006d6dcf8ec5e94a0
for pkg in nodeclient snapshotstore; do
  go test -tags integration -c -trimpath -o "$d/bin/$pkg" "./internal/$pkg"
done
for pkg in nodeclient snapshotstore; do
  echo "$pkg"
  docker --context colima run --pull=never --rm --network none --read-only \
    --cap-drop=ALL --security-opt=no-new-privileges --cpus=2 \
    --memory=1152m --memory-swap=1152m --pids-limit=128 \
    --mount "type=bind,src=$d/bin,dst=/fixtures,readonly" \
    --tmpfs /data:rw,noexec,nosuid,nodev,size=128m,mode=0700 \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m,mode=0700 \
    --workdir /data -e HOME=/tmp -e GOMAXPROCS=2 \
    --entrypoint /bin/sh "$image" -ec '
set -o pipefail
test "$(stat -f -c %T /data)" = tmpfs
test "$(df -k /data | tail -1 | awk "{print \$2}")" = 131072
test "$(ls /sys/class/net)" = lo
grep -E "^(CapEff|CapBnd|NoNewPrivs):" /proc/self/status
sha256sum "/fixtures/$1"
df -k /data
export SHAPEBOX_TEST_S3_ENDPOINT=http://127.0.0.1:8333
export SHAPEBOX_TEST_S3_BUCKET=shapebox-test-storage
export SHAPEBOX_TEST_S3_ACCESS_KEY_ID=$(head -c 10 /dev/urandom | od -An -tx1 | tr -d " \n")
export SHAPEBOX_TEST_S3_SECRET_ACCESS_KEY=$(head -c 20 /dev/urandom | od -An -tx1 | tr -d " \n")
export SHAPEBOX_TEST_S3_STORAGE_FULL_VACUUM_URL="http://127.0.0.1:9333/vol/vacuum?garbageThreshold=0.0001"
case "$1" in
  nodeclient) name=TestPublicationWorkerStorageFullOnRealS3 ;;
  snapshotstore) name=TestContractStorageFullFailsClosedAndRecoversOnRealS3 ;;
  *) exit 2 ;;
esac
run_test() {
  GOMEMLIMIT=400MiB "/fixtures/$1" -test.run "^$name$" -test.v -test.count=1 -test.timeout=18m
}
run_test "$1" | grep "^--- SKIP: $name "
export SHAPEBOX_TEST_S3_STORAGE_FULL=1
if SHAPEBOX_TEST_S3_TLS=1 run_test "$1" >/tmp/negative 2>&1; then exit 1; fi
grep -i "TLS" /tmp/negative
echo "TLS negative control refused"
printf "{\"identities\":[{\"name\":\"local\",\"credentials\":[{\"accessKey\":\"%s\",\"secretKey\":\"%s\"}],\"actions\":[\"Admin\",\"Read\",\"List\",\"Write\",\"Tagging\"]}]}" \
  "$SHAPEBOX_TEST_S3_ACCESS_KEY_ID" "$SHAPEBOX_TEST_S3_SECRET_ACCESS_KEY" >/tmp/s3.json
GOMEMLIMIT=280MiB weed server -s3 -dir=/data -ip=127.0.0.1 -ip.bind=127.0.0.1 \
  -s3.config=/tmp/s3.json -master.volumeSizeLimitMB=16 -volume.max=0 \
  -volume.minFreeSpace=16MiB >/tmp/weed.log 2>&1 &
server=$!
i=0
until nc -w 1 127.0.0.1 8333 </dev/null >/dev/null 2>&1; do
  kill -0 "$server" && test "$i" -lt 45 || { echo "Server unavailable"; exit 1; }
  sleep 1
  i=$((i+1))
done
sleep 3
while true; do df -k /data | tail -1 >>/tmp/samples; sleep 2; done &
status=0
run_test "$1" || status=1
sort -k3,3nr /tmp/samples | head -1
df -k /data
cat /sys/fs/cgroup/memory.events
exit "$status"
' sh "$pkg"
done
```
