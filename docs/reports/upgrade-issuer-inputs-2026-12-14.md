# Offline upgrade witness and issuer inputs, 14 December 2026

The [issuer request](../../internal/machines/upgrade_request.go) accepts
validity in whole seconds from 1 through 1,800. The
[database append](../../internal/machines/upgrade_append.go) reconstructs
that request from the signed authorization before committing. The
[signer](../../internal/executiongrant/upgrade.go) alone can sign both a
half-second and a 1.5-second interval. Neither interval can come from an
accepted request.

Before `a1b3bcef9` the [offline verifier](../../internal/serviceinstall/upgrade_plan_authority.go)
accepted both examples. It also accepted a submicrosecond clock, an offset
on either timestamp and a stopped-machine count above the maintenance
limit. All six cases reached the witness signing callback twice across
separate trials, once from the initial installation and once with the row
already retained as the latest checkpoint. Each trial used a valid
execution signature, a recomputed chain and an empty journal scan.

The [regression test](../../internal/serviceinstall/upgrade_issuer_inputs_test.go)
compares disposable signatures with the actual signer where it permits the
payload. It now requires refusal before witness signing and an empty reply
in all six cases. A one-second grant and a 30-minute grant with 1,000
stopped machines still pass with microsecond timestamps. The
[Linux deadline test](../../internal/serviceinstall/upgrade_issuer_next_linux_test.go)
uses a valid one-second grant and advances the clock to one nanosecond
before expiry for the final journal walk.

## Verification

Go 1.27.3 passed all 45 portable upgrade tests under the race detector
on macOS ARM64 and all 56 Linux ARM64 upgrade tests as root in a disposable
Alpine 3 container with networking disabled. Both suites ran three times
without skips. Native and Linux AMD64 vet passed.

```sh
go test -p 1 -race -v -count=3 -run '^TestUpgrade' ./internal/serviceinstall
go vet -p 1 ./internal/serviceinstall
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet -p 1 ./internal/serviceinstall
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -c -o review.test ./internal/serviceinstall
# Inside the disposable Linux ARM64 container with the copied test binary
./review.test -test.v -test.count=3 -test.run '^TestUpgrade' -test.timeout=3m
```

These checks establish input consistency for the private model. They do
not prove a database commit, operate a live witness or qualify installed
upgrade and rollback.
