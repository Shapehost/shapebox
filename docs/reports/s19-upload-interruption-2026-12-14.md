# Interrupted file upload reads, 14 December 2026

**The sender stops if the source reports an error with the last bytes of
a chunk.** The [client test](../../internal/userclient/file_stream_test.go)
reproduced a false `prepared` response over a local binary WebSocket with
the sender from `0c8ed8233`. The source returned every expected byte and
`io.ErrClosedPipe` on its last read. A subsequent read returned EOF.
`io.ReadFull` discarded the first error because the buffer was full.
The sender emitted the terminal frame and the test peer accepted the upload.

## Behavior after the fix

At `c0086245e`, [SendPayload](../../internal/guestfilestream/wire.go)
propagates the error before emitting the affected chunk or a terminal
frame. [Wire tests](../../internal/guestfilestream/wire_test.go) sent a
64 KiB chunk followed by 37 bytes. Interruption on the first boundary
left zero bytes in staging. Interruption on the second left only the first
64 KiB. Both receivers rejected the unfinished payload. Early EOF failed
and EOF alongside the exact final bytes passed with a matching digest.
A source returning no bytes and no error for 100 consecutive reads now
fails with `io.ErrNoProgress`, including during the final EOF check.
A blocked read still requires the transport owner to interrupt it.

At `3d2233cdf`, the WebSocket caller received an instruction to inspect
transfer status and no prepared state. The peer observed
`io.ErrUnexpectedEOF`. A separate clean stream with the same descriptor
delivered the original bytes and received a prepared response. The test
peer issues tickets and checks framing. It has no guest journal. On an
installation, reconcile transfer status and obtain fresh authorization
before retrying or committing. No automatic replay or offset resume was
added.

## Local verification

Clean macOS ARM64 exports used Go 1.27.3. At `c0086245e`, 52 tests and
three fuzz seed suites passed three times with race detection. Vet passed
for the wire, bridge, relay and user client packages. At `3d2233cdf`,
all six file transfer client tests passed three times with race detection
and client vet passed. Restoring the previous wire implementation in a
temporary export reproduced the false success with the new client test.

```sh
go test -p 1 -race -count=3 ./internal/guestfilestream \
  ./internal/guestfilestreambridge ./internal/filestreamrelay
go test -p 1 -race -count=3 \
  -run '^Test(FileTransfer|FileStreamGatewayPayload|StreamUpload|StreamDownload|StreamExisting|FileCancel|FileUpload)' \
  ./internal/httpapi ./internal/userclient ./cmd/shapebox
```

[Installed workflow tests](../plans/completion/delegation.md#l02)
and [reboot qualification](../plans/completion/delegation.md#l13) remain
open. These results cover local transport behavior only.
