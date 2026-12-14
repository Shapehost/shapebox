# S10 local Compose TLS reload checks · 14 December 2026

The [previous installation checks](s10-installation-migration-preflight-2026-12-14.md)
verified certificate contents. The [reload fixture](../../internal/devcompose/renew_handshake_test.go)
now validates TLS 1.3 handshakes over an in-memory pipe. It initializes two
temporary directories, uses the dashboard's protected key reader and loads
the first localhost certificate. At each of two simulated 31-day intervals,
it renews on the same volume, verifies the old in-memory certificate has
expired, reloads the pair and compares the served certificate with the new
leaf during a verified handshake. Temporary directories are test-owned.
No host clock or trust store changes are required.

The [acceptance driver](../compose-acceptance-driver.md) now checks the
certificate before renewal, after the file changes and after both services
are recreated on retained volumes. The [driver fixtures](../../scripts/lab/test_compose_acceptance.py)
simulate Docker and TLS, including unchanged and stale leaf refusals.

## Local verification

On macOS ARM64, Go 1.27.3 passed all nine top-level development Compose tests
under the race detector and vet passed. Python 3.9.6 passed all eight driver
tests. The Go test binary also cross-compiled for both Linux targets.

```sh
go test -p 1 -race -count=1 ./internal/devcompose
go vet -p 1 ./internal/devcompose
for arch in arm64 amd64; do
  GOOS=linux GOARCH=$arch CGO_ENABLED=0 go test -p 1 -c -o /dev/null ./internal/devcompose
done
python3 -B -m unittest discover -s scripts/lab -p test_compose_acceptance.py -v
```

The [earlier ARM64 container run](current-compose-2026-12-13.md) predates the
renewal check. No Docker invocation, installed process restart, live volume
restore or browser test occurred here. The [subsequent native ARM64 run](s10-compose-arm64-2026-12-14.md) verified renewal, restart persistence and teardown. Native AMD64 remains open.
