# File transfer completion and lost replies, 14 December 2026

The [stream driver](../../internal/streamdriver/file.go) now preserves
the admitted transfer ID when a later action loses its reply. The
[loopback tests](../../internal/streamdriver/driver_test.go) discard a
response after the fake gateway applies each action. Before the fix,
prepare and commit failures each attempted cleanup with an empty ID.
A lost release reply caused another request with an empty ID.

| Lost reply | Observed outcome after the fix |
| --- | --- |
| Prepare | One cleanup release uses the admitted ID. The step fails. |
| Commit | One cleanup release uses the admitted ID. The fake workspace still contains one published file. The step fails. |
| Release | The sole release uses the download ID. The driver reports `release_failed` and counts only the preceding upload. |

Deferred cleanup is best effort. A failed step still requires inspection
of the installed transfer state. A missing commit reply does not establish
whether publication occurred.

## Completion evidence

The [fake gateway](../../internal/streamdriver/fake_test.go) sent a
prepared upload with a committed receipt and, in a separate run, a
download receipt with a different descriptor digest. The old driver
counted nine successful steps in each run and recorded zero integrity
failures. The [user client](../../internal/userclient/file_stream.go)
also accepted the contradictory upload response.

Both paths now apply the [status contract](../../internal/guestfilestream/contract.go)
and compare the descriptor to the prepared transfer. The driver records
one integrity failure and stops before counting the affected step.
The [client tests](../../internal/userclient/file_stream_test.go) require
an empty result and an instruction to inspect transfer status on
inconsistent replies. Clean binary uploads and downloads still succeed.

## Scope

These macOS ARM64 fixtures use Go 1.27.3 and local HTTP and WebSocket
peers. They complement the [sender interruption tests](s19-upload-interruption-2026-12-14.md).
The fake gateway has no durable guest journal. Installed workflow and
reboot evidence remain open under [L02](../plans/completion/delegation.md#l02)
and [L13](../plans/completion/delegation.md#l13).

The following race tests passed three times. Vet passed for both
changed packages. Documentation citation and wire identifier checks passed.

```sh
go test -p 1 -race -count=3 ./internal/streamdriver ./internal/guestfilestream
go test -p 1 -race -count=3 \
  -run '^Test(FileTransfer|FileStreamGatewayPayload|StreamUpload|StreamDownload|StreamExisting|FileCancel|FileUpload)' \
  ./internal/httpapi ./internal/userclient ./cmd/shapebox
go vet -p 1 ./internal/userclient ./internal/streamdriver
```
