# Upgrade issuer publication and interruption rehearsal, 2026-12-14

Revision `f2dce1729` exercises the private S03
[publication protocol](../design/upgrade-issuer.md#recovering-interrupted-publication).
The new checkpoint callback supplies the [responder](../../internal/serviceinstall/upgrade_issuer_responder.go)
with the agreed count and digest only. The test uses disposable keys and
a signed fixture row. No live grant, installer, database or remote service
participated.

## Process exits

The [file fixture](../../internal/serviceinstall/upgrade_issuer_publication_crash_test.go)
starts with a retained genesis statement in each of two temporary directories.
A single immutable successor slot in each directory provides conditional
append. The writer syncs the file, creates a hard link without replacement,
removes the temporary name and syncs the containing directory.

1. The responder confirms genesis. A child exits with code 73 just after
   syncing the checkpoint reservation, before acknowledging it. The parent
   reads the new checkpoint and empty committed history. The responder
   withholds both head and signature. A valid competing row with a different
   request digest cannot replace the reservation.
2. A fresh child receives the same reviewed statement and original row. It
   resumes the conditional history append and exits with code 74 immediately
   after syncing the row. The responder now signs the expected one-entry
   head. A different successor still fails. Exact replay succeeds without
   another append. The responder never returns authorization bytes.

The [callback tests](../../internal/serviceinstall/upgrade_issuer_publication_test.go)
exercise 19 publication and 10 reply cases. These include stale history,
changed trust, corruption, failed or missing writes, cancellation, mutable
caller input, changed sources during signing and a signer returning a valid
signature alongside an error.

## Verification

Go 1.27.3 ran these checks on `./internal/serviceinstall`.

- Darwin ARM64 passed `go test -p 1 -count=1` for the whole package.
  With `go test -p 1 -race -v -count=3 -run '^TestUpgrade'` all 50
  top-level upgrade tests passed three times with zero skips.
- Linux ARM64 used `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -p 1 -c`
  and ran the binary with `-test.v -test.count=3 -test.run '^TestUpgrade' -test.timeout=3m`.
  All 61 top-level tests passed three times with zero skips. Alpine 3 ran
  as root with init, networking disabled, a read-only container filesystem
  and a writable temporary filesystem at `/root`.
- `go vet -p 1` passed natively and for Linux AMD64.

## Limits

The two directories share a filesystem. Linux used tmpfs. The exits show
recovery after a writer process disappears, without testing power loss,
independent storage faults or a simultaneous rollback of both stores. The
parent retained the exact candidate. A deployment needs protected candidate
retention and an explicit resolution if transaction checks prohibit the
reserved row, including after expiry. The offline callbacks do not connect
to the PostgreSQL issuer, perform its audit transaction, protect a live
installation lock or authorize installed upgrades.
