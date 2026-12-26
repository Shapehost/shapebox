# M0-11 interaction timing boundaries, 14 December 2026

The [interaction client](../../scripts/lab/interaction-latency-client/main.go)
previously counted an echo after 5,000,000,001 ns even though the sample
budget was five seconds. It also accepted a late empty read as a quiet
terminal and treated rectangles with zero width or height as pointer
updates. Local tests reproduced these cases before the fix.

The terminal now shares one timeout across the input acknowledgement and
all echo polls. A drain has a separate timeout shared by its reads. The
desktop now bounds the pointer write, requires a nonempty rectangle
intersecting a square extending 32 pixels in each direction from the
pointer and checks the timestamps of the matching update even if the event wins a race
against the timer. The measured latency still ends at the update header.
The complete pixel payload must arrive within the same sample window.

The [tests](../../scripts/lab/interaction-latency-client/main_test.go)
accepted simulated terminal echoes and complete desktop updates at the
deadline. With one extra nanosecond, neither supplied a successful sample.
The terminal case retained the preceding warmup and the summary count
remained zero. A blocked pointer write timed out on a local pipe.

## Initial display and quiet time

The client previously accepted a quiet interval extending past the
30 second settle budget. It could also start measuring before any
initial pixels arrived. A synthetic server that waited for the first
measured pointer move produced a successful sample on the previous code.

Setup now requires coverage of the entire initial screen and a full
150 ms quiet interval within the settle budget. The tests confirmed
that repeated and overlapping tiles with one pixel missing failed,
and that the last pixel in a separate update completed coverage.
Setup pointer and full-frame request writes share a five second window.
Incremental request writes during settling are bounded by five seconds
and the remaining settle budget. Earlier parent deadlines take precedence.
Tests blocked each of these three writes on a pipe with a 50 ms parent
deadline. All three expired before the one second safety close.

Go 1.27.3 on macOS ARM64 passed vet and all 19 tests three times under
the race detector without skips. The suite includes loopback receipts
for both modes. The desktop case received a 1280 × 800 initial screen
at 32 bits per pixel over messages of at most 64 KiB, measured four
pointer movements and confirmed session revocation.

```sh
go vet ./scripts/lab/interaction-latency-client
go test -count=3 -race -shuffle=1797267941507357000 ./scripts/lab/interaction-latency-client
```

These synthetic clocks, pipes and loopback sessions verify the measurement
code. The [installed measurements](../runbooks/m0-baseline-measurement-tools.md#interaction-latency-interaction-latency-client)
still need a qualified guest and a recorded client path. No hardware
latency or SLO follows from this test.

## Terminal cursor checks on 15 December

At `fbaa0087b`, a loopback TLS gateway returned the expected echo byte
with a stale, skipped, fractional or duplicate next offset, a missing
first offset or a first offset beyond the requested cursor. All six
cases counted one sample. Five runs reported completion. The skipped
offset led to a later read failure after counting the sample.

The [interaction client](../../scripts/lab/interaction-latency-client/main.go)
now checks the [PTY read contract](../../internal/guestpty/contract.go)
before advancing the cursor. The same six replies produce incomplete
receipts at the measurement stage, each with zero samples and no echoed
payload in the receipt. At the retained boundary a 4096-byte read passes.
One extra byte fails without moving the cursor.

These checks use synthetic terminal replies only. A matching byte can
still come from unrelated shell output. Use an otherwise idle terminal.
Installed latency distributions and D-06 targets remain open.

```sh
go vet ./scripts/lab/interaction-latency-client
go test -count=3 -race -shuffle=on ./scripts/lab/interaction-latency-client
```

## Offline receipt review on 15 December

The [offline checker](../runbooks/m0-baseline-measurement-tools.md#review-saved-terminal-samples-offline)
accepted a completed five-sample loopback TLS receipt. A separate
[synthetic fixture](../../scripts/lab/interaction-latency-client/review_test.go)
used 100 descending observations of 100,000 through 1,000 ns in
1,000 ns steps. Excluding the five-second warmup gave p50 of 50,000 ns,
p95 of 95,000 ns and p99 of 99,000 ns. The original v1 receipt stays
unchanged.

Tests rejected short runs, altered ranks, a missing or duplicate index,
inconsistent warmups, an unconfirmed close, impossible timing and an
oversized input. Go vet and three shuffled race runs of the client passed
locally. These cases exercise receipt accounting only. Installed terminal
and desktop measurement and D-06 thresholds remain open.

## Split desktop headers on 26 December

The [split-header regression](../../scripts/lab/interaction-latency-client/main_test.go)
places a pointer write between the type byte and the rest of an RFB
update header. With the earlier header-only comparison, the first update
qualified two milliseconds after the write even though its type byte
preceded the write. The client now checks the type-byte read time before
accepting the complete header. The next update qualified at 19 ms and
finished at 32 ms on the fixture clock. Both updates contributed to the
34 bytes read. All 31 top-level client tests passed under race detection.

These times illustrate the test sequence. A real update in the pointer
region can still be unrelated to input. Earlier receipts lack the
type-byte observation and cannot be reclassified offline. Repeat installed
measurements with the corrected client before using them for M0-11.
