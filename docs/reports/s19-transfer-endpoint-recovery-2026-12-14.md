# File transfer endpoint recovery, 14 December 2026

At `8f13dc8ce` the [Linux guest engine](../../internal/guestfilestream/engine_linux.go)
closes each owned stream endpoint once and checks the result before
acknowledging the transfer. Download completion also rechecks the context
and guest epoch. Deadline cancellation still interrupts blocked I/O and
joins the close operation before releasing the session.

## Reproduction and recovery

The [local fixtures](../../internal/guestfilestream/endpoint_recovery_linux_test.go)
used 196,611 binary bytes and a real journal on a temporary filesystem.
Before the fix a failed source close left a PUT in `prepared`. A GET
returned a `streamed` receipt after the destination reported a close
error, cancelled the context or changed the epoch during close. The
engine called Close twice on the normal path. Cancellation produced
three calls in the reproduction.

- **Upload.** The source delivered every byte and then returned
  `io.ErrClosedPipe` from Close. After reopening the engine, the journal
  remained `allocated` with no prepared descriptor or receipt. Commit and
  duplicate write were refused. The workspace target stayed absent.
  Two explicit release calls returned the same receipt. A new transfer
  published exactly the original bytes.
- **Download.** Each of the three failures returned no receipt. With
  the original epoch restored in the fixture, a newly opened engine
  read the entire prepared spool after the workspace file changed.
  The spool digest matched the original upload and the retry returned
  the original bytes. Release left the replacement unchanged.

The destination might already have received the bytes when completion
fails. Reconcile status before retry or release. The fixture restarts a
download from the beginning. It adds no automatic retry or offset resume.

## Verification

A clean archive ran on Linux ARM64 with Go 1.27.3 in a local container
with networking disabled and all capabilities dropped. All 119 top-level
tests and fuzz seed suites across the three packages passed under race
detection with no skips. Both new tests passed ten more race runs.
Vet passed for all three packages.

```sh
go test -p 1 -race -count=1 ./internal/guestfilestream ./internal/guestfilestreambridge ./internal/filestreamrelay
go test -p 1 -race -count=10 -run '^Test(Download|Upload)EndpointFinalizationRecovery$' ./internal/guestfilestream
go vet -p 1 ./internal/guestfilestream ./internal/guestfilestreambridge ./internal/filestreamrelay
```

These fixtures complement the [gateway tests](s19-transfer-completion-2026-12-14.md).
The endpoint failures were injected at the engine interface. Reopening a
journal does not establish persistence through actual guest or host power
loss. [Installed workflow](../plans/completion/delegation.md#l02) and
[reboot evidence](../plans/completion/delegation.md#l13) remain open.
