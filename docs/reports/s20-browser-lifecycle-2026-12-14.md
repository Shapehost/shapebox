# S20 desktop lifecycle in Chromium and Firefox · 14 December 2026

The [opt-in browser test](../../scripts/lab/persistent_workflow_browser_desktop_test.mjs)
drives the shipped dashboard, xterm and noVNC through the
[workflow adapter](../../scripts/lab/persistent_workflow_browser.mjs).
The [loopback fixture](../../scripts/lab/m3_browser_executor/memory_probe_fake.mjs)
simulates the control plane, guest, terminal, package state, Firefox process
inside the guest, framebuffer, permission decisions and lifecycle changes.
Only the test contexts accept its temporary certificate. The adapter's
production TLS policy and browser selection are unchanged.

## Browser results

| Dashboard browser | Initial, generation 1 | Cold restart, generation 2 | Deleted, generation 2 |
| --- | --- | --- | --- |
| Firefox 153.0 | 18 passed | 19 passed | 3 passed |
| Chromium 151.0.7922.34 | 18 passed | 19 passed | 3 passed |

Both ran headless on Linux ARM64 with Node 24.18.1 in the locally cached
Playwright 1.62.1 Noble image as an unprivileged user, with external
networking disabled and all capabilities dropped. The host Chromium run
also passed on macOS ARM64 with Node 22.22.3. The cached macOS Firefox
builds did not match the pinned revision and failed to launch or timed out.
Linux used the matching Firefox revision 1538 and Chromium revision 1234.

The two running phases each checked these 17 results.

- The operator terminal connected, showed the package version and read the data marker.
- The operator downloaded a seeded 64 KiB file and round-tripped another 64 KiB file through the dashboard. Both SHA-256 values matched.
- Control rendered, input produced a fresh marker, the simulated guest reported Firefox, the connection stayed open over 40 seconds, disconnect closed it, the viewer rendered, viewer input closed that stream, and revocation closed the restored control stream.
- A separate foreign-project session was denied both ticket access and attachment for the terminal and desktop.
- No unexpected browser console or page errors occurred.

The initial receipt also required a working reconnect. The restart receipt
required the original live probe to close after stop and the prior
generation to refuse another ticket. Deletion required the second live
probe to close, the deleted machine to refuse another ticket and executor
browser cleanup. Each lifecycle change followed a live-stream barrier.

The test compared every receipt to its project, machine, generation,
phase, nonce and complete required check set. It checked the distinct
foreign project, browser version and screenshot digest on both boots.
Each engine recorded six transfers, two markers, no lost keystrokes and
at most one simultaneous desktop attachment. The browser closed, the
fixture process exited and the private temporary directories were removed.
Synthetic screenshots, certificates, sessions and receipts were discarded.

With the locked Playwright library and both browsers installed, run from
the repository root. The default CI job installs Chromium alone.

```sh
SHAPEBOX_DESKTOP_LIFECYCLE=1 node --test --test-name-pattern='synthetic desktop lifecycle' scripts/lab/persistent_workflow_browser_desktop_test.mjs
```

## Separate gateway checks

The [Go gateway tests](../../internal/httpapi/desktop_integration_test.go)
passed with Go 1.27.3 and the race detector on macOS ARM64. They used
a simulated node and guest. The disposable PostgreSQL 16.16 cluster ran
on a private Unix socket, then stopped and was removed.

Control admission bounded 64 pending
identity checks independently of the 16 unpaired data handshakes. Extra
requests returned HTTP 429. Slots were released and the data slot could
be reused. Membership removal and control demotion each closed an idle
stream in about five seconds and refused the next ticket with HTTP 403.

```sh
go test -p 1 -race -v -count=1 -tags integration -timeout=5m -run '^Test(Desktop.*|BrowserPoolsBoundRelayDataShares|Node.*Relay.*)$' ./internal/httpapi
```

L02 and L03 still need installed guests, real trust and transport,
persistence, input method composition, permission changes and teardown
under the [completion assignment](../plans/completion/delegation.md#s20).

## Terminal composition

The [terminal composition test](../../scripts/lab/persistent_workflow_browser_desktop_test.mjs)
focuses the shipped xterm textarea in a connected operator session. Chromium
151.0.7922.34 passed on both macOS and Linux ARM64. Firefox 153.0 passed
in the same offline Linux image used for lifecycle testing.

The test waits for two more terminal reads at each step. The loopback peer
reports the byte count and SHA-256 of its pending line independently of the
browser. Both browsers matched every expected UTF-8 digest and byte count.

| Action | Pending line | Bytes |
| --- | --- | --- |
| Compose に then にほん | Empty | 0 |
| Commit 日本 | 日本 | 6 |
| Compose と then とう | 日本 | 6 |
| Cancel | 日本 | 6 |
| Compose か and commit 家 | 日本家 | 9 |
| Press x | 日本家x | 10 |

The final text also appeared in xterm's rendered rows. A temporary copy
of the terminal UI that duplicated each input failed the first commit
check with 12 bytes instead of 6. The copy was discarded.

Chromium used the DevTools Protocol composition and text insertion
commands. The first run expected every composition event to be trusted.
Chromium reported 11 trusted starts and updates, plus three untrusted end
events. The test now checks the origin of starts and updates separately
and requires the three exact end values, including the empty cancellation.
Firefox used 14 synthetic DOM events, all untrusted. Both runs closed the
browser and loopback server and removed temporary profiles and sessions.

Chromium runs in the default desktop test file. With both browsers
installed, run the focused pair from the repository root.

```sh
SHAPEBOX_DESKTOP_LIFECYCLE=1 node --test --test-name-pattern='terminal composition' scripts/lab/persistent_workflow_browser_desktop_test.mjs
```

[BRW-13](../security/findings-register.md#brw-13) remains open. These checks
exercise composition in the browser. Native OS input methods, real guest
PTY behavior and a defined terminal latency objective still need evidence.

## Dedicated browser rehearsal

The 14 December temporary Colima profile had three CPUs and 4 GiB
of memory. It used its own engine socket and private scratch mount.
Three readings over 121 seconds matched the guest hostname and memory
total with the Docker engine. Available memory ranged from 3,606,384
to 3,621,400 KiB. Memory pressure was zero for full avg10 and some avg60.
These were profile-specific local checks. The installed gate did not run.

The original UID 501 image was absent. The separate test image used
the historical Playwright base at
`sha256:9bd26ad900bb5e0f4dee75839e957a89ae89c2b7ab1e76050e559790e946b948`.
The offline build used Playwright 1.60.0 with 177 matching module entries
and archived NSS packages at `2:3.98-1ubuntu0.3`. The original package
index hashes matched. No new GPG verification was performed. The TLS
probe refused the untrusted CA, accepted it after import, then refused
the wrong hostname.

Only the image ID changed in a private executor copy at `1072f7adf`.
The rebuilt image was
`sha256:615695aaf5631172ae314c1de8022d450766eec700e0b92e365167d2ea438139`.
It did not replace the installed driver pin. The
[memory probe](../../scripts/lab/m3_browser_executor/memory_probe.py)
used a synthetic control plane and desktop.

| Scenario | Peak MiB | Non-reclaimable MiB | Result |
| --- | ---: | ---: | --- |
| Initial, cold restart and deletion | 494.4 | 451.2 | All three receipts, 139 samples and no missed samples |
| Renderer exit during desktop control | 351.1 | 347.5 | Failure recorded in 0.13 seconds with no acknowledgement |

Both cases reported zero OOM, OOM kill and memory maximum events.
The guardian confirmed cleanup and the fixture directory was removed.
The local result SHA-256 was
`e9903e1c3c7fab342a8c587ec3adb6dbdea27c35d4f60b6236ff465c03c124c8`.

## Browser closure and lease expiry

A separate synthetic desktop rehearsal reached renewal. The first
attempt did not close the browser. Eight headless shell processes
looked like main processes because Chromium had flattened the child
arguments into space-separated titles. The phase completed normally
and received no fault credit. A Linux regression reproduced the issue.

At `322b616a3` the [B1 driver](../../scripts/lab/lw2_stream_faults.py)
recognizes both argument layouts and checks the process type again
before sending the signal. The installed driver now targets the inspected
container ID for both snapshots and the signal. The retry exercised the
selection and signal scripts with one matching main process in the
temporary browser container. The executor reported `browser_process_killed`
during `desktop_renewal` in 0.13 seconds. It exited 1 without a receipt
or acknowledged phase. The guardian verified container absence.
The separate result SHA-256 was
`9980b4328a415abad6ef5974d044290b70aefbafbd023fa36d1e8689588cb766`.

The three driver pin tests passed. Of 36 driver cases, 31 passed on
macOS and 32 passed in unprivileged Linux, including the process identity
test. The others skipped by platform or privilege. An initial Linux
suite invocation used a read-only home and failed during setup. The
rerun used private temporary storage. The dedicated engine had no
remaining containers. Deletion warned about unlocking an already
stopped disk. Subsequent checks found no matching disk, context or
VM. The default profile remained running. Scratch files were removed.

At `80eeec1ee` the [gateway test](../../internal/httpapi/desktop_integration_test.go)
used store admission to model an abandoned attachment on a simulated
node. A WebSocket returned 4409 with 29.975734 seconds left on the
30-second PostgreSQL lease. A new connection completed the RFB handshake
after expiry. The original lease stayed unchanged and unrevoked.
Temporary release and renewal mutations both failed. All seven gateway
cases passed under the race detector. Both vet modes passed with zero
remaining test schemas. Set `SHAPEBOX_DESKTOP_LEASE_EXPIRY=1` for the
integration case `TestDesktopGatewayOneUseModeAndIndependentRevocation/control_expiry`.

The browser-close rehearsal did not run the full W1 driver or reattach
to an installed machine. The separate expiry proof does not establish
immediate release. Keep BRW-19 open for the installed cases.

## Named profile and guardian verification

A second temporary Colima VM on 14 December used three CPUs, 4 GiB
of memory and a private scratch mount. At `da11da990` the real
[operator gate](../../scripts/lab/m3_lab02_qga/operator/gate-watch.sh)
ran with a synthetic configuration and an empty dedicated engine.
Three strict readings from 09:43:21 to 09:45:23 UTC matched the named
VM and engine, both reporting 4,096,004,096 bytes. Available memory
ranged from 3,605,396 to 3,621,260 KiB. Full avg10 and some avg60
pressure were zero throughout the readings.

The original image remained unavailable. The same pinned base and
dependencies as the first rehearsal produced a separate local image
`sha256:4324f50eb2accd7e92139df9886ea0dc147fb40e3ff7374a8758c9b830c2223d`.
The TLS checks again rejected an untrusted CA and a wrong hostname
and accepted the correct host after import. Only the image ID changed
in the scratch executor. The memory probe inherited the named Docker
context. The installed operator launch sequence was not exercised.

| Synthetic scenario | Samples | Peak MiB | Non-reclaimable MiB | Outcome |
| --- | ---: | ---: | ---: | --- |
| Initial, cold restart and deletion | 136 | 507.8 | 456.3 | Three receipts and zero lost keys |
| Renderer exit during desktop control | 5 | 416.9 | 413.4 | Failure in 0.27 seconds without acknowledgement |

Each scenario missed one sample. No sampled OOM, OOM kill or memory
maximum events occurred. All 13 probe checks passed and fixture cleanup
succeeded. The result SHA-256 was
`61c78a2e3fe6e82742a05d48f4a237cd55bb1e319ca30d68cb7e7fe6e6643b8c`.

A separate offline test of the [guardian](../../scripts/lab/m3_browser_executor/guardian.py)
at `6cf98174b`, SHA-256
`77faf7c5b3852b430f82fbe9673f03ed63fb29a15a035521eaa8f06168709d27`,
started a labelled sleep container without mounts or networking.
Closing the owner pipe while it ran produced an explicit removal
receipt. Independent queries by full ID and exact name found no
container. The engine was empty before deletion. Despite an unlock
warning after shutdown, inventory confirmed removal of the temporary
VM, disk and Docker context. The default profile remained running
and selected. Private scratch files were removed.

[TST-027](../security/findings-register.md#tst-027) remains open for
the installed workflow with the matched image and selected profile.
