# M0-11 interaction timing boundaries, 14 December 2026

The [interaction client](../../scripts/lab/interaction-latency-client/main.go)
previously counted an echo after 5,000,000,001 ns even though the sample
budget was five seconds. It also accepted a late empty read as a quiet
terminal and treated rectangles with zero width or height as pointer
updates. Local tests reproduced these cases before the fix.

The terminal now shares one timeout across the input acknowledgement and
all echo polls. A drain has a separate timeout shared by its reads. The
desktop now bounds the pointer write, requires a nonempty rectangle and
checks the timestamps of the matching update even if the event wins a race
against the timer. The measured latency still ends at the update header.
The complete pixel payload must arrive within the same sample window.

The [tests](../../scripts/lab/interaction-latency-client/main_test.go)
accepted simulated terminal echoes and complete desktop updates at the
deadline. With one extra nanosecond, neither supplied a successful sample.
The terminal case retained the preceding warmup and the summary count
remained zero. A blocked pointer write timed out on a local pipe.

Go 1.27.3 on macOS ARM64 passed vet and all 15 tests three times under
the race detector without skips. The suite includes loopback receipts
for both modes.

```sh
go vet ./scripts/lab/interaction-latency-client
go test -count=3 -race -shuffle=1797267662615168000 ./scripts/lab/interaction-latency-client
```

These synthetic clocks, pipes and loopback sessions verify the measurement
code. The [installed measurements](../runbooks/m0-baseline-measurement-tools.md#interaction-latency-interaction-latency-client)
still need a qualified guest and a recorded client path. No hardware
latency or SLO follows from this test.
