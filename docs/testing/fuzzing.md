# Parser fuzzing

Native Go fuzz targets (`func FuzzXxx(f *testing.F)`) for the host-side
parsers that read bytes from a less-trusted side: the guest over vsock, the
browser or node over the relay WebSockets, the node agent over the helper
socket, the node over its mTLS routes, and any client of the enrollment and
certificate-recovery redeem routes, whose certificate request is parsed
before the token is looked up. They were added for
[SEC-14](../security/findings-register.md#sec-14). The inventory, with the
trust boundary of each parser and the parsers not yet covered, is in the
register row.

Each target checks the parser's own invariants, not only that it does not
panic:

- **Bounded allocation.** A declared length above the limit is refused after
  the header, with nothing read or allocated for it. Targets measure
  `runtime.MemStats.TotalAlloc` around one call and count bytes consumed.
- **Round trip.** An accepted value re-encodes and decodes to the same value.
  For the canonical decoders (reboot recovery graph, checkpoint manifest), the
  accepted bytes are exactly the canonical encoding.
- **Strictness.** An accepted message is refused with an extra unknown member
  or a trailing JSON value. Decoders that claim to refuse duplicate keys
  (snapshot export manifest, canonical graph and manifest) refuse an injected
  duplicate, including a case-folded one (`encoding/json` matches member
  names case-insensitively).
- **Semantic bounds.** Validators accept only results bound to their request:
  PTY output only on reads and within `max_bytes`, cursor arithmetic exact,
  writer leases only from open, file bytes matching their digest, exec-job
  tails within `tail_bytes`, RFB rectangles inside the signed geometry, and
  view-mode RFB never forwarding input.
- **No goroutine leak.** `FuzzRelay` runs the whole desktop relay over
  `net.Pipe` and checks that no relay or helper goroutine remains after
  `Relay` returns. It inspects stacks instead of `runtime.NumGoroutine`,
  which races with the fuzz framework's own per-input goroutines.

## Targets

| Package | Target | Parser | Boundary |
|---|---|---|---|
| `internal/guestprotocol` | `FuzzReadFrame` | `ReadFrame` (u32 length + strict JSON, 64 KiB) | guest → host vsock |
| `internal/guestpty` | `FuzzResultValidateFor` | `Result.ValidateFor` (PTY output, cursors, leases) | guest → host vsock |
| `internal/guestfile` | `FuzzResultValidateFor` | `Result.ValidateFor` (file get/put results) | guest → host vsock |
| `internal/guestexecjob` | `FuzzObservationValidateFor` | `Observation.ValidateFor` (exec-job tails and counters) | guest → node → CP |
| `internal/guestfilestream` | `FuzzReadMetadata` | `ReadMetadata` (u32 length + strict JSON, 16 KiB, fresh destination) | guest ↔ host ↔ gateway ↔ client |
| `internal/guestfilestream` | `FuzzReceivePayload` | `ReceivePayload` (u64 offset + u32 length chunk frames) | guest ↔ host ↔ gateway ↔ client |
| `internal/guestdesktopbridge` | `FuzzReadFrame` | `ReadFrame` (u32 length + strict JSON, 16 KiB) | guest → host vsock |
| `internal/guestpreviewbridge` | `FuzzReadFrame` | `ReadFrame` (u32 length + strict JSON, 16 KiB) | guest → host vsock |
| `internal/desktoprfb` | `FuzzServerStream` | `copyServer` (RFB server messages) | guest → browser |
| `internal/desktoprfb` | `FuzzClientStream` | `copyClient` (RFB client messages) | browser → guest |
| `internal/desktoprfb` | `FuzzHandshake` | `handshakePolicy` (RFB 3.8 handshake, ServerInit name length) | guest and browser |
| `internal/desktoprfb` | `FuzzRelay` | `Relay` (whole relay; lifecycle and goroutines) | guest and browser |
| `internal/terminalrelay` | `FuzzResponse` | `decode` + `Response.ValidateFor` | node → CP WebSocket |
| `internal/desktoprelay` | `FuzzDecodeJSON` | `decodeJSON` (behind `ReadJSON`) | node ↔ CP WebSocket |
| `internal/filestreamrelay` | `FuzzDecodeJSON` | `decodeJSON` (behind `ReadJSON`, warm-cleanup bound) | node ↔ CP WebSocket |
| `internal/previewrelay` | `FuzzDecodeJSON` | `decodeJSON` (behind `ReadJSON`, fresh destination) | node ↔ CP WebSocket |
| `internal/httpapi` | `FuzzTerminalFrame` | `terminalDecode` + `terminalFrame.request` | browser → CP WebSocket |
| `internal/httpapi` | `FuzzNodeDecode` | `decode` (16 KiB node-route bodies) + pure validators | node → CP mTLS |
| `internal/enrollment` | `FuzzParseCSR` | `parseCSR` (one PEM CSR block, x509 parse, signature check, 16 KiB) | any client → CP redeem, before the token lookup |
| `internal/hostruntime` | `FuzzDecodeRecoveryGraph` | `DecodeRecoveryGraph` (canonical, 8 MiB) | node → helper and CP |
| `internal/checkpoint` | `FuzzDecodeManifest` | `DecodeManifest` (canonical, 64 KiB) | node and storage → helper |
| `internal/snapshotexport` | `FuzzDecode` | `Decode` (duplicate keys, depth, 32 MiB) | bucket → node and CP |
| `internal/localhelper` | `FuzzPublicationRestoreWrite` | publication restore write framing (u32 metadata length + chunk) | node agent → helper socket |
| `internal/localhelper` | `FuzzHelperRoutes` | 105 JSON routes of the helper sockets through their real handlers (`MaxBytesReader` + strict decoder + validators, 1 KiB – 16 MiB) | node agent → helper socket |
| `internal/guestprotocol` | `FuzzGuestResultValidators` | `ShutdownResult`, `NetworkState`, `NetworkRebindResult` and `AndroidReadiness` `ValidateFor`, behind `ReadFrame` | guest → host vsock |
| `internal/androidops` | `FuzzDecodeResult` | `DecodeResult` (Android action stdout, 16 KiB, every action) | guest → host |
| `internal/androidops` | `FuzzAPKPackage` | `APKPackage` (zip end record, central directory, one manifest, 1 MiB) | client upload → guest → host |
| `internal/androidops` | `FuzzManifestPackage` | `manifestPackage` (binary AndroidManifest.xml, string pool budget) | client upload → guest → host |
| `internal/hostruntime` | `FuzzOfflineExt4Superblock` | `offlineExt4Superblock` (`offline_filesystem.go`, ext4 primary superblock, CRC32C) | guest-written disk → helper |
| `internal/previewgateway` | `FuzzSanitizeResponse` | `sanitizeResponse` (guest response headers: `Set-Cookie`, stripped headers) | guest → browser |
| `internal/previewgateway` | `FuzzStripRequest` | `stripRequest` (credential, forwarding and gateway-cookie stripping) | browser → guest |
| `internal/httpapi` | `FuzzCPRouteDecoders` | `decodeReboot` (8 MiB), `decodeRebootRegistration` (16 MiB + 64 KiB), `decodeRebootCollection` (16 KiB), `decodeTransition` (1 MiB), `decodeCheckpointCleanup` (256 KiB), `decodeExec` and `decodeFile` (64 KiB) | node → CP mTLS; project routes |

`FuzzHelperRoutes` and `FuzzCPRouteDecoders` are table-driven: one target
covers every decoder that shares a decode path (bounded reader, strict JSON
decoder, trailing-value check). The fuzzer picks the table entry with its
first input.

- `FuzzHelperRoutes` serves each route with its real handler. The manager
  (`route_fuzz_runtime_test.go`) implements every interface a route asserts
  and fails every call; the helper trusts a key that nothing in the corpus is
  signed with. So no input carries a valid grant, and the target checks that
  no route answers 2xx or calls a manager method other than a lookup or
  inspection (and the transition evidence assembly, which only reads host
  state). The five permitted route and method pairs in
  `designUngranted` cover qualification smoke and its fence
  ([root-controlled profile](../architecture/helper-linux-smoke.md)),
  operator recovery and file stream repair on the root-only operator
  socket, and plain Stop on the runtime helper socket. The owner accepted
  the availability risk of plain Stop under [A2](../decisions-brief.md)
  ([SEC-76](../security/findings-register.md#sec-76)).
  `TestOperatorStopGrantBoundary` keeps the controller's authorized stop
  outside that permission. Their stubs record the call,
  and `TestHelperRouteBodyBounds` requires a seed to reach every exception. A
  body that the route's own request type refuses must never reach the
  manager. `TestHelperRouteBodyBounds` pins the table to the handlers: an
  unbounded body is read to exactly one byte past each route's bound.
  `TestHelperRouteTableCoversHandlers` derives the route set from the
  handler source (every path compared with `URL.Path`, directly or after
  `strings.TrimPrefix`) and fails when a dispatched route is neither in the
  table nor in `helperRoutesNotFuzzed` (109 routes: 105 fuzzed, 4 excluded:
  the publication restore write framing, which `FuzzPublicationRestoreWrite`
  covers, and three GETs without a body). The four reboot routes are served
  with a recovery policy that holds no state directory and the zero
  preparation manager. The fuzz generation observation fails, so retirement
  and collection stop before authorization and before any host state is
  opened. The zero manager refuses a preparation before it starts its worker
  and a commit for want of an active session, so every input gets the same
  answer.
- A route whose request carries an execution grant must not call the manager
  at all before it refuses the grant, not even a lookup or inspection
  (`grantCarrying`; lookup and progress routes that share a request type with
  their mutating route are exempt). No input carries a valid grant, so any
  call is one the CP did not authorize. This property, added in part 2, kills
  a dropped `authorized-stop` grant check: that route then reaches `Inspect`.
- `FuzzCPRouteDecoders` decodes into the named body types of each decoder's
  call sites (and the distinctive members of the anonymous ones), in three
  body modes: exact, followed by unbounded whitespace, and declared one byte
  over the bound. The reboot decoders must answer 413 `request_too_large`
  with `limit_bytes` exactly when the bound is hit, and before reading any
  byte when the declared length is over it. The others answer 400
  `invalid_request`. A decoded value's `Valid` must not panic.
  `TestCPDecoderBounds` checks that a body of exactly the bound is accepted
  and one byte more is refused.
- Both seed from real values: `transitiontest.FillSeed` fills each request
  type with values from the transition and lifecycle fixture builders where
  it has them. A builder that panics fails every caller rather than being
  skipped (`TestSeedBuildersDoNotPanic`). For the helper routes FillSeed
  cannot fill well enough to pass the handler's own validation,
  `helperRouteRequests` (`route_fuzz_seeds_test.go`) builds one valid request
  each from the package's handler-test fixtures. The command is for the
  helper's trusted node, and the grant is signed by a key the fuzz trust does
  not accept, so the seed is refused only at the grant check. All 105 routes
  have a seed the handler decodes (an answer other than its decode refusal),
  and `TestHelperRouteBodyBounds` requires each of them (61 of 101 in part 1).
  `transition-resume` refuses a body it cannot decode and a grant it cannot
  verify with the same answer (one `TransitionExecutionAuthorization.ValidAt`),
  so its seed counts as decoded when its execution is valid (`sameRefusal`).
  The reboot routes have no package fixture for a valid graph-bound command;
  their seeds are version 3 executions, which decode and get the typed
  version 3 refusal. On every route with a decoded seed, the handler itself
  must give its decode refusal to that seed plus an unknown member.
- Two harness defects in `FuzzCPRouteDecoders` were found by its first lab
  runs and fixed in the target, not the product
  ([#722](https://github.com/Shapehost/shapebox/pull/722)). An exact-mode
  body longer than the bound is declared over it, so the reboot decoders
  rightly answer 413 before reading. And a body with a syntax error before
  the bound that streams past it (`,` followed by unbounded whitespace) may
  be refused 400 rather than 413: the JSON decoder reads to the bound before
  it reports the error. The read stays at bound + 1.
  `TestCPDecoderBounds` still pins 413 for a valid streamed prefix. The
  second input is kept as a corpus seed.

Lab host (8 CPU, 12 GB, golang:1.27.3, `-parallel 4`): `FuzzHelperRoutes`
1,207,336 executions in 90 s; `FuzzCPRouteDecoders` 1,092,210 executions in
120 s. Neither found a crash, panic or unbounded allocation.

Part 2 ([#728](https://github.com/Shapehost/shapebox/pull/728)), lab host
(8 CPU, 12 GB, golang:1.27.3, unprivileged, `-parallel 6`,
`-fuzzminimizetime 100x`, 75 s each): `FuzzHelperRoutes` 1,138,527
executions (105 routes); `FuzzGuestResultValidators` 9,829,331;
`FuzzDecodeResult` 8,986,991; `FuzzManifestPackage` 8,801,910;
`FuzzAPKPackage` 10,406,893; `FuzzOfflineExt4Superblock` 2,949,996;
`FuzzSanitizeResponse` 4,711,055; `FuzzStripRequest` 5,387,631. No crash,
panic or unbounded allocation in the runs. `FuzzSanitizeResponse` failed on a
seed before the runs: a guest `Set-Cookie` with whitespace around the
`Domain` attribute name passed the gateway
([SEC-77](../security/findings-register.md#sec-77), fixed here; the seed
stays in the corpus).

The part-2 targets check:

- `FuzzGuestResultValidators`: the host's request is fixed and the guest's
  frame is fuzzed. An accepted result must bind exactly what an independent
  field-by-field oracle restates, survive an encode/decode round trip, and be
  refused once one binding changes (stop operation, DNS, target
  configuration, container).
- `FuzzDecodeResult`: one host request per action (describe, list, logcat,
  uninstall, launch, orientation, text, install). An accepted result is bound
  to its operation, device, action and binding. It carries only the members
  its action allows (log only for logcat, sorted packages, the install
  digest), re-encodes to an accepted result, and refuses an unknown member and
  a trailing value. Allocation is bounded by the input.
- `FuzzAPKPackage` and `FuzzManifestPackage`: allocation is bounded by the
  manifest and string-pool budgets, not by declared counts. An accepted
  package name is valid. The whole-APK target checks that `archive/zip` sees
  exactly one manifest. The manifest target checks that the same manifest in
  a minimal APK gets the same answer from `APKPackage`.
- `FuzzOfflineExt4Superblock`: with `seal` set the harness recomputes the
  CRC32C, so mutations reach the field checks. Accepted evidence is `Valid`
  and restates its input (UUID bytes, superblock digest, size). It is given
  only for a cleanly unmounted, error-free, orphan-free superblock whose block
  count matches the size.
- `FuzzSanitizeResponse` and `FuzzStripRequest`: the oracles read headers and
  cookies the way a browser or the guest would (case-insensitive names,
  whitespace-trimmed attributes, any split of the `Cookie` header). The stdlib
  `httputil.ReverseProxy` streams the body; the target covers the product's
  header decisions on a response parsed under the transport's 16 KiB header
  bound.

The relay and browser decoders were split from their socket reads
(`decodeJSON`, `decode`, `terminalDecode`) so they can be fuzzed without a
WebSocket. Behaviour is unchanged. The socket read limit stays in front of
each decoder, so an oversized message is refused while it is read, before it
is buffered whole; `TestReadJSONControlBound` (desktop, file-stream and
preview relays), `TestReadMessageBound` (terminal relay) and the
`read_limit_refuses_before_decode` case of `TestTerminalGatewayTypedCloseReasons`
(browser terminal, 8 KiB, PostgreSQL integration) pin each limit at the socket.
The relay seed corpora include valid messages at and one byte above each bound,
so seed replay alone catches a weakened size check. The redeem certificate
request parse was extracted the same way (`enrollment.parseCSR`).

## Running

Fuzzing builds instrumented binaries and runs one target per `go test`
invocation. Run on the lab host, never on the Mac's Colima VM. Use a private
`GOCACHE`: the fuzz corpus cache lives in `$GOCACHE/fuzz`.

Seed corpora only (fast, part of the ordinary unit tests):

```sh
go test -run '^Fuzz' ./internal/...
```

One target for a bounded time:

```sh
export GOCACHE=/root/f14-gocache
go test -run '^$' -fuzz '^FuzzReadFrame$' -fuzztime 5m -parallel 2 ./internal/guestprotocol
```

`hostruntime` needs a private temporary directory:

```sh
chmod 755 /tmp && mkdir -m 700 /tmp/w && export TMPDIR=/tmp/w
go test -run '^$' -fuzz '^FuzzDecodeRecoveryGraph$' -fuzztime 5m -parallel 2 ./internal/hostruntime
```

The helper targets need a smaller minimization budget (see below):

```sh
go test -run '^$' -fuzz '^FuzzPublicationRestoreWrite$' -fuzztime 5m -fuzzminimizetime 100x -parallel 2 ./internal/localhelper
go test -run '^$' -fuzz '^FuzzHelperRoutes$' -fuzztime 5m -fuzzminimizetime 100x -parallel 4 ./internal/localhelper
go test -run '^$' -fuzz '^FuzzCPRouteDecoders$' -fuzztime 5m -fuzzminimizetime 100x -parallel 4 ./internal/httpapi
```

The part-2 targets:

```sh
go test -run '^$' -fuzz '^FuzzGuestResultValidators$' -fuzztime 5m -parallel 2 ./internal/guestprotocol
go test -run '^$' -fuzz '^FuzzDecodeResult$' -fuzztime 5m -parallel 2 ./internal/androidops
go test -run '^$' -fuzz '^FuzzAPKPackage$' -fuzztime 5m -parallel 2 ./internal/androidops
go test -run '^$' -fuzz '^FuzzManifestPackage$' -fuzztime 5m -parallel 2 ./internal/androidops
go test -run '^$' -fuzz '^FuzzOfflineExt4Superblock$' -fuzztime 5m -parallel 2 ./internal/hostruntime
go test -run '^$' -fuzz '^FuzzSanitizeResponse$' -fuzztime 5m -parallel 2 ./internal/previewgateway
go test -run '^$' -fuzz '^FuzzStripRequest$' -fuzztime 5m -parallel 2 ./internal/previewgateway
```

`FuzzOfflineExt4Superblock` needs the private temporary directory above.

The table-driven targets and their bound tests also run as ordinary tests:

```sh
go test -run 'TestHelperRouteBodyBounds|FuzzHelperRoutes' ./internal/localhelper
go test -run 'TestCPDecoderBounds|FuzzCPRouteDecoders' ./internal/httpapi
```

These commands are not in CI. Run them on the lab host when a route decoder,
its bound or its request type changes.

Run at most four targets at once with `-parallel 2` in an 8-CPU container.
The status line can show `0/sec` for several seconds while the coordinator
minimizes a new input. That is normal; judge a run by its final `execs`.

`FuzzPublicationRestoreWrite` takes inputs of about 8 KiB. With the default
minimization budget (60 s per new input) it spends the whole run minimizing:
about 1,200 executions in 5 minutes. Pass `-fuzzminimizetime 100x` (about 3
million executions in 5 minutes). The target re-signs a placeholder grant on
each run with a fixed key, so the same input takes the same path however long
the run is and in every worker process. A grant signed once at setup would
expire after its lifetime and differ per worker.

`FuzzDecodeManifest` and `FuzzDecodeRecoveryGraph` minimize their large
canonical inputs slowly as well: in a 60-second run with the default budget
they can spend the whole minute on the first new input (7 executions in the
#660 review). With `-fuzzminimizetime 100x` they reach about 2.8 million and
0.7 million executions per minute.

## Crashers

A failing input is written to `testdata/fuzz/<Target>/<hash>` in the package
and is then replayed by every ordinary `go test` of that package. Triage each
one:

1. Replay it: `go test -run '<Target>/<hash>' -count=100 ./internal/<pkg>`.
2. If the parser is wrong, make a minimal product fix, keep the corpus file as
   the regression test and add a `fixed` row to the
   [findings register](../security/findings-register.md). If the fix needs a
   security-design decision, leave the row open and say so.
3. If the target's invariant is wrong (a harness false positive), fix the
   target, delete the corpus file and record the reason in the PR.

`FuzzHelperRoutes` and `FuzzCPRouteDecoders` minimize slowly too. They spend
most of a default-budget run minimizing: in a 45-second trial,
`FuzzHelperRoutes` ran 0 executions per second for 25 of the 45 seconds. Pass
`-fuzzminimizetime 100x`.

## Not yet covered

Every host-side parser listed in the SEC-14 row now has a target. Not fuzzed:
the body streaming of the stdlib `httputil.ReverseProxy` in the preview
gateway (stdlib code; the product's header decisions are fuzzed), and the
four helper routes in `helperRoutesNotFuzzed` (the publication restore write
framing, which `FuzzPublicationRestoreWrite` covers, and three GETs without a
body). Add parsers in the same style when they change.
