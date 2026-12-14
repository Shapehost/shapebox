# Upgrade issuer checkpoint rehearsal, 2026-12-14

Revision `f8b150d96` exercises the private S03/S08
[issuer responder](../../internal/serviceinstall/upgrade_issuer_responder.go)
with disposable keys and in-memory sources. No installer ran or grant was
issued on a host.

## Reproduction and result

Before the change, each of three [regression cases](../../internal/serviceinstall/upgrade_issuer_checkpoint_test.go)
reached the signing callback once. One source omitted an unused grant and
returned the valid genesis history. Another supplied a different request
digest for the same grant and recomputed the history head. The third lacked
a separate checkpoint. All three passed internal history checks. All three
now return a recovery error before signing, with no head or signature.

The [checkpoint protocol](../design/upgrade-issuer.md#confirming-the-responders-source)
authenticates the observed count and digest twice per reply. Fourteen
additional cases cover stable genesis, key separation across five roles,
incorrect signature domain or trust, pending publication, advancement during
signing, source failure, cancellation, replay and checkpoint key replacement.
Failures after signing suppress the result even if the signer succeeded.

## Verification

Go 1.27.3 ran the following checks on `./internal/serviceinstall`.

- Darwin ARM64 ran `go test -p 1 -race -v -count=3 -run '^TestUpgrade'`.
  All 47 top-level tests passed three times with zero skips.
- Linux ARM64 used `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -p 1 -c`
  and ran the binary with `-test.v -test.count=3 -test.run '^TestUpgrade' -test.timeout=3m`.
  All 58 top-level tests passed three times with zero skips. The process
  ran as root in Alpine 3 with init, networking disabled, a read-only
  container filesystem and a writable temporary filesystem at `/root`.
- `go vet -p 1` passed natively and for Linux AMD64.

## Remaining acceptance

A separately pinned key alone cannot prove independent storage or durable
publication. Both sources could agree on a stale head that includes the
retained prefix. Changes between samples or after the last read can escape
detection. Installed acceptance still requires authenticated provisioning,
coordinated publication, independent retention, recovery after interruption
and an installed review under the installation lock.
