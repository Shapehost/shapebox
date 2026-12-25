# M3 fault matrix drivers: P1, S1, V1 and N1

Status: **NOT DRILLED.** The [installed fault matrix](m3-installed-fault-matrix.md)
uses the [pinned drivers](#pins) for P1 (BRW-20), S1 (BRW-24), V1 (BRW-23, hostile guest) and N1
(node↔CP partition). Nothing on this page has run on lab02 or any installed
host. It credits no register row. The drivers ran only against fakes, the real
guest file-stream bridge in a container (P1), and the real preview gateway in
a unit test (V1).

Each case runs inside an LW2 or LW3 window, under the matrix runbook's
[prerequisites](m3-installed-fault-matrix.md#prerequisites),
[conventions](m3-installed-fault-matrix.md#conventions) and
[stop conditions](m3-installed-fault-matrix.md#stop-conditions). That runbook
stays the source for every row this page does not name. The M3-05 snapshot
step is on its own page, [M3-05 offline snapshot and fork readback](m3-05-offline-snapshot-readback.md).

## Common rules

Every driver below:

- refuses (exit 2) before it sends anything unless the run ID
  (`lw2-<YYYYMMDD>-<1..12 [a-z0-9]>`, or `lw3-…` for the Mac clients), the
  lab02 boot ID and an exact confirmation that names the case, its one target
  and the run (`--lab-confirm=<case>:<target>:<run>`) are given;
- touches only its own target: one fixture machine (P1, S1, V1), or one owned
  packet-filter table that matches only the node unit's sockets (N1);
- writes one receipt and never overwrites it. The QGA payloads also record the
  run on lab02 with `O_EXCL` under `/run/agents-cloud-lab/lw2-<case>/<RUN>/`, so
  a mutating payload cannot run twice for one run;
- never prints a secret. The Mac clients keep the session cookie, CSRF token,
  tickets and the preview cookie in memory. They read the session from the
  operator's existing `vmctl user login` state directory (a `0700` directory
  holding a `0600` `session.json`, under directories no other user can write).
  The P1 payload needs no credential at all;
- is sent only while its bytes equal its row in [Pins](#pins). Its exact
  command, the payload or binary SHA-256 and the receipt go into the window
  report.

The window's run ID `RUN`, the boot ID `BOOT` (read by `observe-state.sh`
just before the case) and the fixture IDs are written into the run scope
before the case starts. Use the `compose` and `send` helpers of the
[fresh cycle conventions](m3-lab02-fresh-cycle.md#conventions-for-every-phase).

The Go clients are built on the Mac from the reviewed commit, once per window,
and their SHA-256 is recorded before the first use:

```bash
cd "$K"   # the reviewed clean checkout
for c in terminal-stress-client preview-hostile-client; do
  CGO_ENABLED=0 go build -trimpath -o "$E/bin/$c" ./scripts/lab/$c && shasum -a 256 "$E/bin/$c"
done
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$E/bin/preview-hostile-fixture" ./scripts/lab/preview-hostile-fixture
shasum -a 256 "$E/bin/preview-hostile-fixture"
```

## P1: guest parser refuses malformed streams on its own (BRW-20)

**What it proves.** The guest's own file-stream parser refuses malformed
frames when no gateway, control plane or helper filters them first. The 14
November gateway qualifier could not show that
([integrity report](../reports/m3-file-stream-integrity-2026-11-14.md)), which
is why BRW-20 is open.

**Mechanism.** `scripts/lab/m3_fault_psvn/p1-guest-parser.sh`, a root QGA
payload, connects to one fixture machine's guest bridge on vsock port 1026.
It uses the Firecracker vsock socket in the VM's jail and the same `CONNECT`
handshake the helper uses (`internal/hostruntime/file_stream_linux.go:30`).
The guest bridge checks no signature itself: it binds only the guest boot ID
and agent epoch (`internal/guestfilestreambridge/bridge.go:300`), and the
host is the authority. So the payload needs no signing key, and no upstream
check can stop a malformed byte. That is stronger than a "signed" client, and
it is the point of the case. It finds the VM as the single `firecracker`
process in the leaf `$H/persistent/<VM>`, the same leaf naming as
[LW7](lw7-oom-drill.md).

**Cases, in order.** Each runs on a fresh connection.

1. `discover` reads the guest boot ID and agent epoch.
2. A control upload of 131,172 bytes runs through `prepare`, `write`,
   `commit` and `release`. It must commit. If it does not, the payload
   releases the control transfer (when `prepare` reserved it), records the
   answer as `control.release`, and sends nothing else (exit 4), because the
   refusals below would prove nothing.
3. Eight malformed metadata frames are sent: zero length, length over
   16 KiB, not an object, an unknown field, a trailing value, an unknown
   operation, the wrong version, and an expired request. Each must get no
   reply at all.
4. One plain `lookup` must answer `absent`. This is the control for cases 3.
5. Seven malformed payload streams are sent. Each uses its own transfer
   after a valid `prepare`, and each has one defect:
   - the wrong digest;
   - a terminal frame before the declared size;
   - no terminal frame (EOF);
   - an offset gap;
   - a chunk one byte over 64 KiB;
   - one byte past the declared size;
   - a descriptor that does not match the command.

   Each must end without a `prepared` status. A `lookup` must then show
   neither `prepared` nor `committed`, a `commit` must get no reply, and a
   `release` must answer `released`. The parser rules are
   `internal/guestfilestream/wire.go:142` and `:145`.

**Fixture.** Use a fresh running fixture machine in the target project.
Nothing else may run on it. Read its leaf ID with the LW7 observer, or as the
only directory under `$H/persistent` that holds a firecracker process.

```bash
compose "$E/p1.sh" "$K/scripts/lab/m3_fault_psvn/p1-guest-parser.sh" \
  BOOT_ID=$BOOT RUN=$RUN VM=<leaf> LAB_CONFIRM=--lab-confirm=p1:<leaf>:$RUN
send "$E/p1" "$E/p1.sh"
```

**Pass.** Exit 0, verdict `guest_refused`, `cases_ok` 16 of 16, and
`control.committed` true. Then run one ordinary exec as the operator:
`ls -1 /data/workspace | grep '^lw2-p1-'` must print exactly the control file name. The guest engine publishes into `/data/workspace`.
`UNEXPECTED_ACCEPT` (exit 3) means the guest accepted malformed bytes. That
is a BRW-20 finding. Stop and report it. Do not run the case again.

## S1: terminal relay stress, capacity at the bound (BRW-24)

**What it proves.** At the node terminal relay's bound, one project's
terminals in a tight loop are held to that project's share of the node: they
wait for each other and none closes, and a terminal stream of another project
keeps working.

**The bound.** The node terminal relay runs two calls per node connection,
and the control plane shares those two slots per project
([BRW-81](../security/findings-register.md#brw-81), fixed in source): one per
project at the default `stream_shares.project_percent` of 50. A call of a
project at its share waits, unsent, for its own project's call to be answered
(`internal/terminalrelay/broker.go`, `Call`); the other project's call takes
the free slot. Only a project's own 17th waiting call on one node is refused,
`4429 capacity`, and a call that finds no slot within its 8 s bound closes
`4504 node_timeout` (`internal/httpapi/terminal.go`,
`terminalCallFailure`). With 2 to 4 stress streams neither happens, so no
stream closes. Before BRW-81 the two calls were shared by every project on the
node: the stress streams closed `4429 capacity` and the observer could close
too.

**Mechanism.** `scripts/lab/terminal-stress-client` (Mac, through the
tunnel) runs these steps:

1. It opens one observer terminal in the foreign account's own project and
   machine. The observer reads every 200 ms.
2. It opens `--streams` (2 to 4) terminals on the stress fixture machine,
   which stays within the four-live-terminals-per-machine quota.
3. For `--duration` (10 to 120 s) the stress terminals issue back-to-back
   `read` calls.
4. It records each stream's calls, its slowest call (`slowest_call_ms`) and
   its typed close, then writes the receipt.

It creates terminals only on these two machines.

```bash
"$E/bin/terminal-stress-client" --origin=https://127.0.0.1:18443 --ca-file="$P/server-ca.pem" \
  --state-dir="$P/state-operator" --project=<target project> --machine=<stress fixture> \
  --observer-state-dir="$P/state-foreign" --observer-project=<foreign project> --observer-machine=<foreign fixture> \
  --streams=4 --duration=60s --run=$RUN --boot-id=$BOOT --lab-confirm=s1:<stress fixture>:$RUN \
  --receipt="$E/s1/receipt.json"
```

**Pass.** Exit 0 with verdict `share_held`: no stream closed, every stress
stream made calls, and the observer stayed open and kept answering. Record
the observer's `slowest_call_ms`. `OBSERVER_AFFECTED` should no longer occur.
The other outcomes are:

- `CAPACITY_CLOSE` (exit 3): a stress stream closed `4429 capacity`. This is
  the per-node bound of a release before BRW-81; on a release with the fix it
  is a finding.
- `STRESS_STARVED` (exit 3): a stress stream made no call in the window.
- `UNEXPECTED_CLOSE` (exit 3): a stream closed with any other code, including
  `4504 node_timeout`.
- `OBSERVER_AFFECTED` (exit 3): the observer closed, failed or never
  answered: the BRW-81 regression. This includes an observer that stops
  answering inside the window: a call that outlives its own 10 s bound is
  recorded as `call_timeout`, not as the end of the window.

Stop on `4429 capacity` in any case, including S1 after BRW-81.

## V1: hostile preview guest (BRW-23)

**What it proves.** A hostile preview application cannot do any of these
through the installed gateway:

- set a cookie for another host or a gateway cookie, including the SEC-77
  spelling and a SEC-78 informational answer;
- reach the browser with `Clear-Site-Data`, `Service-Worker-Allowed`,
  `Alt-Svc` or an authentication challenge;
- widen, weaken or repeat any of the gateway's five security headers (HSTS,
  `Cache-Control`, `Referrer-Policy`, `X-Content-Type-Options`,
  `Cross-Origin-Opener-Policy`);
- read the dashboard's credentials;
- serve oversized or stalled headers, or receive a service-worker,
  cross-site, foreign-origin or `/_agents/` request.

The row had no definition before this page. This is the definition.

**Mechanism.**

- `scripts/lab/preview-hostile-fixture` is a static guest program on
  `127.0.0.1:8080`, built from `scripts/lab/previewhostile`. It reads no file,
  runs no command, and exits after `--lifetime`.
- `scripts/lab/preview-hostile-client` (Mac) runs these steps:
  1. it creates one preview route (`port` 8080) on the fixture machine;
  2. it bootstraps one preview session through the tunnelled preview
     listener, with SNI set to the route host;
  3. it sends each of the 15 cases once;
  4. it reads the fixture's `/hits` counters;
  5. it revokes its route.

Each expected status is the gateway's source rule:

- a refused guest cookie, oversized headers and the 10 s header timeout give
  502 (`internal/previewgateway/gateway.go:250,283,372-378`);
- service workers give 403 (`internal/previewgateway/gateway.go:178-180`);
- `/_agents/` paths give 405 (`internal/previewgateway/gateway.go:182-184`).

`internal/previewgateway/v1_hostile_fixture_test.go` runs the same cases
against the real gateway. It also checks that every guarded case fails when
sent straight to the guest, which shows the fixture really is hostile.

**Install the fixture.** Use the ordinary user CLI on one fixture machine, as
the operator:

1. `vmctl user file-upload --name preview-hostile-fixture --input "$E/bin/preview-hostile-fixture"`.
2. One exec that marks the file executable and starts it detached:
   `/usr/bin/systemd-run --unit lw2-v1-fixture --property=RuntimeMaxSec=1200 /data/preview-hostile-fixture --marker <RUN> --lifetime 15m`.
3. One exec of `ss -ltn 'sport = :8080'`, which must list the listener.

The install needs the preview listener (`--preview`, as for V2). Without the
listener, V1 is `not run: no preview listener`.

```bash
"$E/bin/preview-hostile-client" --origin=https://127.0.0.1:18443 --ca-file="$P/server-ca.pem" \
  --state-dir="$P/state-operator" --project=<target project> --machine=<fixture> \
  --preview-connect=127.0.0.1:<tunnelled preview port> --preview-ca-file="$P/preview-ca.pem" \
  --run=$RUN --boot-id=$BOOT --lab-confirm=v1:<fixture>:$RUN --receipt="$E/v1/receipt.json"
```

Every case also fails if any informational (1xx) answer reaches the client.
The Go client would otherwise hide a forwarded `103` behind the final
answer (SEC-78). Every case, refusals and upstream failures included, also
fails unless each of the five security headers appears exactly once with the
gateway's value ([BRW-82](../security/findings-register.md#brw-82)); the
`hsts_not_widened` and `security_headers_not_weakened` cases have the guest
send its own values for them.

**Pass.** Exit 0 with verdict `gateway_refused_hostile_guest`: 15 of 15
cases, and `revoke_status` 200. `check_FAILED` (exit 3) lists each case that
differs. Stop it with an exec of `systemctl stop lw2-v1-fixture`.

## N1: node↔CP partition

**What it proves.** While the node agent cannot reach the control plane:

- opens and renewals end with 4503 `node_unavailable` or 4504
  `node_timeout`;
- no machine is marked stopped because its heartbeat aged;
- after the partition is removed, the node reconnects with no duplicate
  runtime.

**Mechanism.** `scripts/lab/m3_fault_psvn/n1-node-partition.sh` is a root QGA
payload. It adds one owned table, `inet agents_cloud_drill`. Its only rule is
`meta skuid <NODE_UID> ip daddr <CP_ADDR> tcp dport <CP_PORT> counter drop`
(`ip6 daddr` for an IPv6 `CP_ADDR`) on the output hook. Only sockets owned by
the node unit's UID and only that one destination match, so SSH, the browser
tunnel, the helper, the control plane and any other destination of the node
agent on the same port keep their traffic. The table name follows the
[resilience drills scope](resilience-drills.md#scope-and-authority).

The payload holds the table for `HOLD_S` (30 to 300 s) and samples the drop
counter, the node unit and the node agent's connections every 5 s
(`node_connections` to `CP_ADDR:CP_PORT`, `node_connections_elsewhere` to
`CP_PORT` at any other address). It then deletes the table itself. It refuses
unless:

- `NODE_UID` is the real UID of the node unit's active MainPID (61002 on an
  installed host: `internal/serviceinstall/units.go:21`);
- every process with that UID runs in the node unit;
- `CP_ADDR` is a canonical unicast IPv4 or IPv6 literal (not unspecified,
  multicast, link-local, reserved or IPv4-mapped);
- the node agent holds an established connection to `CP_ADDR:CP_PORT`;
- the table does not exist yet.

**Removal is guaranteed three ways.**

1. **Dead-man timer.** Before it adds the table, the payload arms a transient
   systemd timer, `agents-cloud-drill-n1-<RUN>.timer`, that runs
   `nft delete table inet agents_cloud_drill` `HOLD_S` + 120 s later. If the
   timer cannot be armed, nothing is added (exit 4, `deadman_FAILED`). The
   payload disarms it only after the table is verified absent, so a failed
   removal leaves it armed.
2. **Signals.** `SIGHUP`, `SIGINT` or `SIGTERM` during the hold deletes the
   table and exits 4. A signal during or after the delete is recorded and
   does not cut it short.
3. **`MODE=remove`.** If the payload is killed (`SIGKILL`, a guest-agent
   restart, a crash) or the host is lost, the dead-man timer removes the
   table. `MODE=remove` removes it sooner and disarms the timer.

Read `CP_ADDR` and `CP_PORT` from the node agent's established connection in
`ss -tnp state established` on lab02 (the peer column, without brackets).

```bash
compose "$E/n1.sh" "$K/scripts/lab/m3_fault_psvn/n1-node-partition.sh" BOOT_ID=$BOOT RUN=$RUN MODE=drop \
  NODE_UID=61002 CP_ADDR=<CP address of that connection> CP_PORT=<its port> HOLD_S=180 \
  LAB_CONFIRM=--lab-confirm=n1:61002:<address>:<port>:$RUN
send "$E/n1" "$E/n1.sh"      # blocks for HOLD_S
```

While it holds, from a second Mac shell:

- after 30 s, request a new terminal ticket and attach, and attach a desktop
  stream, on a running fixture. Record each close code;
- read `vmctl user machines`. No machine may change `observed_state`.

**Pass.** All of these must hold:

- the payload exits 0 with verdict `removed`, `removed: verified`,
  `deadman.arm_exit` 0, `deadman_disarm_exit` 0, and `dropped_packets`
  above 0;
- every open made during the hold closed 4503 or 4504;
- no machine changed state;
- after `observe-settled.sh` shows the node Ready again, a fresh terminal
  attach works;
- `ps` shows one VMM per machine.

If the payload ended without `removed: verified`, the table may still be in
place. Then send `MODE=remove` once, with the same `NODE_UID`, `CP_ADDR` and
`CP_PORT` and without `HOLD_S`, and stop. If that also fails, the dead-man
timer still removes the table by `HOLD_S` + 120 s after the start; check with
`nft list table inet agents_cloud_drill` (it must fail) before anything else
runs.

## Source observations made while building the drivers

These come from the source and from the unit and harness runs. None of them
is lab evidence. The review of
[#868](https://github.com/Shapehost/shapebox/pull/868) triaged them as
follows.

- **S1 bound was per node: register row [BRW-81](../security/findings-register.md#brw-81)
  (fixed in source, medium, proposed; lab evidence pending).** The node
  terminal relay's two-call in-flight limit was shared by every project on
  the node, and any failed call ends the stream. A project that kept that
  window full therefore closed other projects' terminals with `4429
  capacity`. The control plane now shares the window per project, a call
  waits for a slot instead of being refused, and only a project's own waiting
  calls can be refused, so S1 expects `share_held`. See
  [S1](#s1-terminal-relay-stress-capacity-at-the-bound-brw-24).
- **Security headers twice: register row [BRW-82](../security/findings-register.md#brw-82)
  (fixed in source, low, proposed).** On a proxied answer, the real preview
  gateway sent each of its five security headers twice: it set them on the
  writer first, then on the proxied answer, and the proxy adds the answer's
  headers. The doubled `Cross-Origin-Opener-Policy` does not parse as a
  structured-field item, so a browser can ignore it. The gateway now clears
  them from the writer before proxying, so each answer carries exactly one
  copy, the gateway's, and V1 checks that on every case.
- **One open file transfer per guest: not a product defect.** The guest engine
  refuses every new `prepare` while any transfer is neither released nor
  committed (`internal/guestfilestream/engine_linux.go:594`), except an
  uncertain PUT whose payload has left staging, which holds only itself
  ([BRW-80](../security/findings-register.md#brw-80)). That matches the
  control plane's own admission bound of one active transfer per machine
  (`internal/machines/file_stream.go:193`), and the control plane's cleanup
  loop releases a transfer its client abandons
  (`internal/httpapi/file_stream.go:531-550`). Only a transfer opened directly
  on the bridge, as P1 does, bypasses that cleanup; the guest's own sweep
  releases it once its command is 15 minutes past `expires_at`
  (`internal/guestfilestream/engine_linux.go:1259`). So P1 releases every
  transfer it opens, including the control upload on its error paths, and a
  P1 run killed mid-case blocks file streams on its fixture for at most about
  20 minutes (its commands expire after 300 s). An unreadable journal entry is
  a different case, already [BRW-80](../security/findings-register.md#brw-80).
  The control file lands in `/data/workspace`.

## Pins

The hashes below were computed from merged revision `eb20ab604`.
`python3 -I scripts/lab/test_m3_fault_psvn_pins.py` checks each file
against its recorded SHA-256. A driver change must reset the affected
pin set to the pending state until the changed files have merged.
Pin verification alone does not qualify a driver on an installed host.

| File | SHA-256 |
| --- | --- |
| `scripts/lab/m3_fault_psvn/p1-guest-parser.sh` (P1, mutating in one guest) | `a274a35032fa286f2b877534fd9e604c7e2977cc90ec3f30d05126a25920f50b` |
| `scripts/lab/m3_fault_psvn/n1-node-partition.sh` (N1, mutating) | `44da2c90cdf738a0e1deb75d284e0e8745ddc33d818f382ba42b7af9a141dcd4` |
| `scripts/lab/faultclient/faultclient.go` (S1, V1) | `63606a86bec446e4df1577f42ffeeb044aba3e681c609918365a89c181df1a8e` |
| `scripts/lab/terminal-stress-client/main.go` (S1) | `2801ba3155f873543a1e31421cf342d2ff9b522cfa9f8b2dd3cbc60256ba5332` |
| `scripts/lab/previewhostile/previewhostile.go` (V1) | `55efd1db95e695e8e5cc718e427922ad9cd82fc8933b9ddf47a86f04d83ee62d` |
| `scripts/lab/preview-hostile-fixture/main.go` (V1, guest) | `a5d2b7f2cf6d0d90579ddb91fcd5774039c31528f82f0e5aef96e2a218183181` |
| `scripts/lab/preview-hostile-client/main.go` (V1) | `c2cebcd1418fdfce00c9fd7c4bf20f46c4904d8475a279b6a32e673836457adb` |
| `scripts/lab/test_m3_fault_psvn_payloads.py` (tests) | `f884a9de932d542be3a55e6c341780d69ba975de2952dff04460ef945495ca42` |

## What this page does not establish

- Nothing here has run on lab02. Each case's evidence is its window report.
- P1 shows the guest bridge's own refusals. It says nothing about the helper
  or the gateway, which BRW-20 does not ask about.
- S1 drives one bound, the node relay's in-flight limit. The control-plane
  pools (HTTP 429 before the upgrade) need more machines than one window's
  fixtures, and stay with the [load test](lab-load-test.md).
- V1 covers HTTP answers. Preview WebSocket abuse stays with the existing
  local evidence.
- N1 partitions only node→CP traffic on the single host. A two-host partition
  is the M7 drill.
