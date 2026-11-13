# Trusted runtime profiles — verified bounded acceptance, 13 November 2026
Actual run [service-split-4ffde3975fc2](evidence/m2-trusted-runtime-profiles/service-split-4ffde3975fc2.json) passed in **567.131281 seconds** with verified cleanup. Its [341-file source manifest](evidence/m2-trusted-runtime-profiles/service-split-4ffde3975fc2-source-sha256.json) matches the corrected `9db9300` product revision. Final PR review and merge remain pending.

Both restricted-network guests retained the explicit legacy shape and digest `1b2bd813696af4bf922f3183c70c8132310859c8bfdff8a4cb2849c3ea5a0a2b` in started receipts. The run also passed the initial omitted-profile lifecycle, third-admission denial, inter-VM denial, cold restart with data retention, peer preservation, agent restart, both deletions, dual-child helper shutdown and no resurrection after helper restart. This qualifies the bounded legacy profile only.

The fresh parent comparison from **08:47:07 to 08:56:52 UTC on 13 November** found identical containers, running services and firewall: [before](evidence/m2-trusted-runtime-profiles/parent-pass-before.json), [after](evidence/m2-trusted-runtime-profiles/parent-pass-after.json). This claim applies to that interval, not all historical baselines.

The first bounded implementation adds an immutable portable resource shape, optional template/command identity, durable local resource accounting and exact qualification checks. Actual execution remains limited to the existing qualified lab shape: one vCPU, 256 MiB guest RAM, 512 MiB overhead, 256 MiB combined root/data logical budget, 512 MiB disk headroom and PID limit 64. Candidate profiles may be registered, but discovery and new admission reject unqualified shapes, including known template IDs and candidates whose only difference is PID limit.

Legacy omitted fields retain historical JSON/hashes and receipt interpretation. Explicit profile identity is bound into commands, runtime statuses, stop completion and durable owner records. Cold restart cannot resize or change the profile. This does not add a new Linux image, mutable profile registry, multiple qualified artifact tuples or mixed-profile runtime qualification.

## Validation and retained findings

The full snapshot passed race tests for runtimeprofile 1.012 s, hostruntime 10.087 s, localhelper 6.360 s, migrations 9.606 s, HTTP 15.743 s, nodeclient 7.689 s, userclient 4.568 s, cmd/node-agent 1.014 s and cmd/vmctl 1.066 s.

The machines suite ran for 51.663 s and failed a stale expected row count after the administrative undercut test was changed to hold two one-vCPU reservations. Root corrected the expected count to two and the memory/disk undercut thresholds to 1,535 MiB. The prior fixture had used an unsupported two-vCPU/320-MiB shape; its normalization preserves capacity and quota boundary intent rather than qualifying that shape. The corrected focused admission rerun passed in 1.511 s; vet, four Linux builds and the Darwin CLI build also passed. These initial checks preceded the final actual acceptance above.

Tests cover legacy encoding, partial/digest/resource mismatch, strict stored-profile decoding, candidate registration without discovery/admission/reservation, exact runtime status identity and synthetic aggregate resource accounting. Synthetic shapes are test inputs, not qualified runtime products.

## Remaining acceptance

Complete final revision review and PR merge. The next candidate work binds one Ubuntu image and resource shape into qualification; its implementation and tests are underway, but it is not yet qualified. Package installation and root/data persistence require separate actual evidence. No new image, mixed-profile fleet or full M0–M7 gate is closed here.

Current outer-VM observations show four per-vCPU quotas of `100000/100000`, without an observed aggregate CPU cap; no one-core aggregate limit is assumed.

## Capability and actual fixture boundary

Explicit-profile placement also requires a generation-bound fleet capability observed through the root helper and authenticated heartbeat. The node replaces this hint on each observation; missing or failed probes do not retain prior support. Control-plane checks require matching reported/qualified/capability generations. This is a scheduling hint, not an atomic backend-lifetime fence: a stale-admission window can exist during backend replacement, and the helper remains authoritative and rejects unsupported execution. No universal guarantee that every process restart changes a cgroup inode is assumed.

The `--explicit-runtime-profile` fixture keeps the initial single-manager lifecycle on the legacy omitted-field path, then configures the fleet and admits two restricted-network peers with the explicit qualified legacy shape. It checks the exact shape and canonical digest in both started receipts. Source review found the shape field order matches shared canonical encoding and the mode does not silently convert explicit identity to nil. The final source-bound result above passed this fixture.

Capability integration validation passed: hostruntime 7.294 s, localhelper 6.387 s, machines 51.720 s and nodeclient 7.482 s with race detection and PostgreSQL integration enabled, followed by vet, four Linux builds and the Darwin CLI build. Source was formatted in the VM and synchronized back locally. The explicit-profile harness compiles and passed source review; its subsequent corrected actual run passed as recorded above.

Actual run `service-split-223967a70abd` failed waiting for the explicit fleet pair to run, with verified cleanup and 341 matching tracked source hashes. Investigation found delivery compared template structs by pointer identity after profile fields were added; independently decoded equal profiles were rejected. The correction compares immutable profile values while retaining nil-versus-explicit identity. The delivery/start regression and full machines integration race suite passed (51.615 s), followed by vet, four Linux builds and the Darwin CLI build. Source review found no blocking issues; the subsequent corrected run above supplies actual rerun evidence. Parent containers, running services and firewall remained identical over the fresh interval. This attempt remains failed and does not qualify explicit profiles.
