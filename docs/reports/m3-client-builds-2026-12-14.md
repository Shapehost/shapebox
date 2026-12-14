# M3 stream close and terminal stress clients, 14 December 2026

**Both Mac clients reproduced byte for byte in two offline builds.**
Neither binary ran. No session, tunnel, lab installation or live drill was
used. These results supplement the [LW2 client rehearsal](m3-terminal-desktop-review-2026-12-14.md#driver-sources-and-client-build).

| Client and case | Clean source revision | Bytes per binary | SHA-256 of both builds |
| --- | --- | ---: | --- |
| [stream-close-client](../../scripts/lab/stream-close-client/main.go), G1 reader and T1 | `45bd688fe7af8ee404868366d3763dd8a0e189e5` | 10,149,810 | `0f9dace24843f071cd6b339a094c0495a7e50a485b7509ba2ec9ce4428c34625` |
| [terminal-stress-client](../../scripts/lab/terminal-stress-client/main.go), S1 | `eb20ab6049cd81239ccfb30542890b2256d7885f` | 10,120,834 | `f8c4e02571d270a7e7d308797df469d514db1100ca35f688f6243c6c464c384e` |

## Method

The [fault matrix](../runbooks/m3-installed-fault-matrix.md) names the
G1 and T1 merge. The [S1 source pins](../runbooks/m3-fault-drivers-p1-s1-v1-n1.md#pins)
use the later merge. Each pass started with an empty Go build cache
and used a fresh detached Git worktree for each client. The two passes
shared the local module cache. Git status was clean before and after each
build. On Go 1.27.3 for Darwin ARM64, with `c` set to the client name and
`out` outside the worktree, the commands were

```sh
export GOENV=off GOWORK=off GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local
export GOMAXPROCS=2 CGO_ENABLED=0
go build -trimpath -o "$out" "./scripts/lab/$c"
go version -m "$out"
shasum -a 256 "$out"
```

All four binaries recorded the expected `vcs.revision` and
`vcs.modified=false`. Direct `cmp` checks passed for both pairs.

Two clean checkouts of `ada66fbc37ea4672eea5c0c1e3bf2152e7cd0fd6`
each passed four [fault matrix checks](../../scripts/lab/test_m3_fm_pins.py)
and three [payload pin checks](../../scripts/lab/test_m3_fault_psvn_pins.py)
under `/usr/bin/python3 -IB`. The two client entry points and S1's shared
`faultclient.go` matched their source digests in the respective build
worktrees and both verification checkouts.

## Installed evidence still needed

Record the actual window builds and digests before use, including
`READER_SHA256` for G1. The build hashes include Git revision metadata.
G1 still needs the old terminal and reattachment results. Desktop and file
streams need separate coverage. T1 needs the expired-ticket results for
both terminal and desktop. S1 needs every stress stream to make progress
while the other project's observer keeps answering, with no stream
closures. M3-01 and M3-03 remain in progress.
