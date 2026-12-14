# Linux ARM64 dashboard rehearsal, 14 December 2026

All four [dashboard fixtures](s39-dashboard-suite-2026-12-14.md) passed
at `e0c99a9cb2e9e7f745a0ab442d3b94ff81f415b2` in Chromium 151.0.7922.34.
Each fixture passed twice on Linux, first with a static build and then
with Go race detection enabled for the HTTP tests. The CLI ran without
race instrumentation in both runs.

| Fixture | Completed | Schema cleanup | Credential cleanup |
| --- | --- | --- | --- |
| TestIdleBrowserFixture | Yes | Yes | Yes |
| TestOIDCBrowserFixture | Yes | Yes | Yes |
| TestAccountRecoveryBrowserFixture | Yes | Yes | Yes |
| TestSnapshotRecoveryBrowserFixture | Yes | Yes | Yes |

The [runner](../../scripts/ci/dashboard_browser.py) required exactly one
named Go pass per fixture, no skips and only the final result file in
each work directory. A separate query of `pg_namespace` counted zero
schemas after excluding `public`, `information_schema` and names beginning
with `pg_`. PostgreSQL stopped cleanly. The disposable containers and
private staging directory were removed.

## Static build

A first attempt to compile the race-enabled HTTP test in Linux exhausted
the 1,056 MiB build container's memory while compiling `internal/hostruntime`.
Its cgroup recorded one OOM kill. That container was removed before any
database or browser started. For the static run, three new Colima
samples one minute apart showed at least 3,065,932 KiB available with
memory PSI `full avg10` and `some avg60` both zero.

Use a clean archive with the Go packages, migrations, scripts and fixtures.
Vendor from a populated offline module cache. These commands ran on macOS
ARM64 with Go 1.27.3.

```sh
export GOPROXY=off GOMAXPROCS=2
go mod vendor
export GOOS=linux GOARCH=arm64 CGO_ENABLED=0 GOMEMLIMIT=800MiB
go build -p=1 -mod=vendor -o shapebox ./cmd/shapebox
go test -p=1 -mod=vendor -c -tags integration -o http.test ./internal/httpapi
```

The SHA-256 values matched before and after transfer.

```text
0c50ca7c9925cb1e84ea028d189b266dcdd714a4b2171771f0497697c2b0f04d  http.test
3e0f966be64ed03d397b5f98484ad7ac75e6fdc6fbd6649b5f07ae097fe28c36  shapebox
```

## Race-enabled HTTP tests

A second serial cross-build on macOS avoided repeating the failed
in-container compilation. Use a fresh copy of the same archive and vendor
as above. Use the ARM64 sysroot from cached `golang:1.27.3` image
`sha256:e519d3b0a5b285e5aa53ab9eef02bc6bbb9cb04608389b743a136a9ce75f0d1e`.
Preserve the following directories and their internal symlink targets.

- `usr/include` and `usr/lib/linux/uapi/arm64`
- `usr/lib/aarch64-linux-gnu` and `usr/lib/gcc/aarch64-linux-gnu`

Resolve `lib` to `usr/lib` and `usr/lib/ld-linux-aarch64.so.1` to
`aarch64-linux-gnu/ld-linux-aarch64.so.1` within the private sysroot.
Set `CC` to a wrapper that passes its arguments to Apple Clang 21.0.0
after `--target=aarch64-linux-gnu --sysroot="$SYSROOT" -fuse-ld="$LLD"
-Wno-unused-command-line-argument`. Use absolute paths and expose the
Rust 1.100.0 linker as `ld.lld` (LLD 23.1.5). With the same offline and
memory settings as the static build, run

```sh
export GOOS=linux GOARCH=arm64 CGO_ENABLED=1
go test -p=1 -mod=vendor -race -c -tags integration -o http.test ./internal/httpapi
go build -p=1 -mod=vendor -o shapebox ./cmd/shapebox
go version -m http.test
```

The test metadata confirmed `-race=true`, `CGO_ENABLED=1`, `GOOS=linux`
and `GOARCH=arm64`. Both file hashes matched across transfer.

```text
86104927b2a734cefc92549bf20caeb70d3fe36b2c781f217f5dacf3f1400437  http.test
cbc12d3904f64a23758b9b16d6b07e643de143c8de0194f11c721afa8fa3032c  shapebox
```

Before this run, three fresh Colima samples one minute apart showed at
least 2,979,348 KiB available with both pressure readings zero. The
browser container peaked at 762,589,184 bytes with zero memory limit
events. The database container recorded limit events. Neither cgroup
recorded an OOM kill. The independent schema query again returned zero.

## Isolation for each run

Both containers ran as non-root users with no capabilities, no new
privileges, no mounts or published ports and limits of two CPUs and
384 processes each. Tar streams supplied all inputs. In the static run both cgroups recorded
memory limit events and zero OOM kills.

- The 320 MiB Go 1.27.3 container used `--network none`. To avoid the
  PostgreSQL image's automatic volume, extract the PostgreSQL 16 binaries,
  libraries and share directory from cached `postgres:16.16-trixie` layers
  into a private prefix inside the Go container. Initialize a fresh UTF-8
  cluster and create `shapebox_test` on `127.0.0.1` only.
- The 900 MiB Playwright 1.62.1 Noble container shared only the first
  container's loopback network. It ran Node 24.18.1 and Python 3.12.3.
  Verify both Playwright package archives against the
  [lockfile](../../scripts/lab/package-lock.json) before unpacking.
  Place the two binaries together in a mode 0700 directory. Import the
  runner from the archived scripts, require `database_allowed` and call
  `exercise` in `CASES` order with that directory, the absolute Playwright
  module path and the disposable database URL. This bypasses only the
  runner's local build and command-line setup.

This rehearsal used synthetic accounts, a local TLS issuer and seeded
control-plane state. Installed identity, guest recovery and the dedicated
M3 browser executor still require separate evidence.
