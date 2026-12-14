# Checkpoint clock replies, 14 December 2026

M5-03 remains open. On `8a367e98c`, the [host clock checks](../../internal/hostruntime/checkpoint_clock.go)
accepted 12 inconsistent readiness cases and 14 clock replies containing
unrelated results or metadata. In all seven cases with an ambiguous
acknowledgement, the host continued to the date observation.

The host now requires both `clock-sync-v1` and `exec-v1` before capture
and on restored readiness. It needs exec to read the guest clock after
the setter returns. When present, shutdown, network and Android readiness
must name the expected boot and advertise their respective capability.
Android readiness also needs a well-formed profile digest. This checks
its format only. The clock path does not choose the Android profile.

The [regression tests](../../internal/hostruntime/checkpoint_clock_test.go)
exercise both acknowledgement and date observation over Unix sockets
using the production handshake and guest frame codec. Mixed replies now
return `ErrRecoveryRequired`. A failed acknowledgement ends the exchange
after one request. Clean exchanges still read the date on a second
connection. The readiness tests use constructed responses, including a
valid guest advertising both network and Android capabilities.

## Reproduction

Run these commands from the repository root with Go 1.27.3.

```sh
go test -count=3 -race -shuffle=on -run '^Test(CheckpointClock|Guest(Frame|Rejects|Deadline|ExecRejects))' ./internal/hostruntime
go test -count=3 -shuffle=on -run '^TestClock' ./internal/guestprotocol
```

The first command passed on macOS ARM64. Linux ARM64 binaries compiled
with `CGO_ENABLED=0` ran the same selections without the race detector
inside an offline container with a read-only root and no capabilities.
Nine hostruntime and three guestprotocol tests passed three times each
without skips. Guest setter tests used a callback. No clock was changed.

The fixture does not establish restored vsock continuity, guest clock
correction after a real pause, session recovery or installed Android
readiness. Those require installed evidence on the selected release.
