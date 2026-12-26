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

## Boot identity and disk probes on 15 December

At `fbaa0087b`, a successful exec result accompanied by unrelated
readiness metadata or another operation's result still supplied stdout
to the [boot and disk checks](../../internal/hostruntime/persistent_linux.go).
The [framed tests](../../internal/hostruntime/guest_probe_test.go)
reproduced all 15 combinations for each of the two request IDs.
At `88e4b1e25` the [probe client](../../internal/hostruntime/guestclient.go)
uses the same response checks as the checkpoint date observation.
All 30 mixed responses failed with no stdout. Both clean controls
returned their expected bytes. The smoke boot and block probes use the
same client.

A second test closed the first connection one byte before the end of
the boot reply. The client reported unexpected EOF and returned no boot
ID. A second explicit request on the same Unix socket path completed a
new handshake and returned the expected boot ID. The client did not
automatically retry the interrupted command.

```sh
go test -count=10 -race -shuffle=on -run '^Test(CheckpointClock|Guest(Frame|Rejects|Deadline|ExecRejects|ExecReconnect))' ./internal/hostruntime
```

All 11 tests passed ten times each on macOS ARM64 with Go 1.27.3.
The same selection passed ten times each in a network-disabled Linux
ARM64 container with a read-only root and no capabilities, using a
cross-compiled test binary without cgo or race detection. The socket
fixtures execute no guest commands. They do not prove an installed
vsock reset, session survival or peer preservation across helper loss.
M0-08 and M5-03 remain open. The bounded M5-04 result is unchanged.

## Clock sample order on 26 December

At `d9a3cd92c` the guest date reply could precede the clock setter's
acknowledgement by one nanosecond and pass. Both host readings were
within three seconds of the request. The [clock check](../../internal/hostruntime/checkpoint_clock.go)
now compares each reply with its predecessor using both elapsed time
and host wall time. Both must stay within three seconds of the initial
request. The independent context deadline still applies.

The [tests](../../internal/hostruntime/checkpoint_clock_test.go) reproduced
the reversed reply order before the fix. They now reject either reply
moving backwards and a total duration one nanosecond over budget. Equal
readings and the exact three-second boundary pass with a live context.
The shuffled race command above passed ten repetitions. Synthetic UTC
samples do not simulate a host clock adjustment under a monotonic timer.
The installed vsock and session checks remain open.
