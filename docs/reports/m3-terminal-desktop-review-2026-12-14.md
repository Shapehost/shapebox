# M3 terminal and desktop review, 14 December 2026

**M3-01 and M3-03 remain IN_PROGRESS.** This review covers offline tests,
fixture sources and a reproducible client build through `159eb32ea`. It
adds no installed results. The [November rerun](m3-lab02-step3-rerun9-2026-11-19.md)
showed terminal authentication, desktop input and viewer rejection both
initially and after cold restart on release `85718976`. The guest desktop
bridge has since changed in [#761](https://github.com/Shapehost/shapebox/pull/761).

## Offline checks

A clean archive of `d5202abc6` reproduced the following results on Darwin
ARM64 with Node 22.22.3 and Go 1.27.3.

| Command | Result |
| --- | --- |
| `node --test internal/httpapi/*test.mjs scripts/lab/m3_fm_t2_browser_test.mjs` | 275 passed, 2 skipped, 0 failed. All 269 dashboard tests passed. The two optional T2 browser end-to-end cases skipped. |
| `go test -p 1 -race -v -count=1 ./internal/guestpty ./internal/terminalrelay` | 8 guest PTY and 43 relay top-level tests passed, no skips. |

The two new [controller tests](../../internal/httpapi/terminal_controller_test.mjs)
change only test coverage. On reconnect the controller requests the same
16 KiB frame at cursor 3. A late render callback from the previous connection
cannot advance the cursor or request more output. The new callback releases
the read, and the same terminal reports exit status 17. A second test rejects
16 KiB plus one byte before rendering and clears the queue, even though its
Base64 length equals that of a valid full frame.

## Driver sources and client build

The [installed fault matrix](../runbooks/m3-installed-fault-matrix.md) records
nine LW2 files for B1, L3, U1 and J2 in `090e65160` and four more for G1,
T1 and T2 in `159eb32ea`. In a clean archive of the latter, all three
[test_lw2_stream_fault_pins.py](../../scripts/lab/test_lw2_stream_fault_pins.py)
and four [test_m3_fm_pins.py](../../scripts/lab/test_m3_fm_pins.py) checks
passed with `/usr/bin/python3 -IB`. All 13 recorded SHA-256 values also
matched the corresponding Git blobs at both `eb20ab604` and the
[#1022 merge](https://github.com/Shapehost/shapebox/pull/1022) `45bd688fe`.

Two separate archives of `2f411fc8f`, each with an empty Go build cache,
produced byte-identical [LW2 clients](../../scripts/lab/lw2-stream-fault-client/README.md)
with Go 1.27.3 on Darwin ARM64. Each build used the following command
with a distinct cache directory.

```sh
CGO_ENABLED=0 GOPROXY=off GOWORK=off GOTOOLCHAIN=local GOFLAGS= GOENV=off \
  GOCACHE="$(mktemp -d)" go build -trimpath -buildvcs=false \
  -o lw2-stream-fault-client ./scripts/lab/lw2-stream-fault-client
```

The binary measured 11,484,018 bytes with SHA-256
`3789094b8d085a005f2a0895d200bd0e08d081cf01ef824dc09d8478f64d82b5`.
The private build receipt has SHA-256
`c13bb219d1263b416046afb67ef225fc7e3887e95d9a3fc790939ed611203128`.
The client was never executed or installed. The separate stream-close and
S1 stress clients each require their own binary verification.

## Remaining acceptance evidence

- **M3-01** needs current installed bounded output and backpressure,
  connection limits and S1 concurrent load. Record that a busy project waits
  while other projects continue. Reconnect still needs the historical
  [BRW-03](../security/findings-register.md#brw-03) failure explained.
  The fault and lifetime cases include G1, T1, T2, B1, L3 and U1. Separate
  a deterministic unknown result from an actual crash. H1 still needs a
  payload and the FM-H1 decision before any helper restart with live VMMs.
- **M3-03** needs a current desktop candidate, initial and cold control
  and viewer checks, and installed concurrent load showing that control
  stays responsive while data pools are busy. For
  [BRW-27](../security/findings-register.md#brw-27), record a cold Firefox
  page navigation or a reviewer's explicit acceptance of the narrower
  launch check. The earlier `firefox_launched` flag establishes launch alone.

## Pending write and broker exit

At `5765ea88d` the [Linux broker test](../../internal/guestprotocol/pty_broker_crash_linux_test.go)
ran the production terminal broker in a disposable child. Its WebSocket
connected to a synthetic bridge and the real PTY manager writing to
a full anonymous pipe. The writer was blocked in the manager before
SIGKILL and still blocked after the child exited. The pipe timeout
produced UNKNOWN. A replacement broker observed next sequence two.
After draining the pipe and resetting its deadline the exact retry
returned UNKNOWN and delivered no duplicate bytes.

With `SHAPEBOX_TEST_PTY_BROKER_CRASH=1`, five ordinary and three
race-enabled runs of `TestPTYBrokerCrashDuringBlockedWrite` passed on
Linux ARM64. Both vet configurations and the AMD64 cross build passed.
Allowing early completion or introducing duplicate delivery failed the
test. The unprivileged containers and temporary inputs were removed.
The race log SHA-256 was
`afd37fccd9d3ebac89828aa85d0bd5356d364b04a62c6318ed39efaa07091234`.

The broker crash overlapped the write. It did not cause the timeout.
BRW-25 still needs the [installed drill](../runbooks/m3-installed-fault-matrix.md)
with an identified service, real guest PTY, pending-write proof, close
code, reattachment and guest continuity.
