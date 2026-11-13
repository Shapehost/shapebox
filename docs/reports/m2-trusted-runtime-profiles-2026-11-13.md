# Trusted runtime profiles — actual acceptance pending, 13 November 2026

The first bounded implementation adds an immutable portable resource shape, optional template/command identity, durable local resource accounting and exact qualification checks. Actual execution remains limited to the existing qualified lab shape: one vCPU, 256 MiB guest RAM, 512 MiB overhead, 256 MiB combined root/data logical budget, 512 MiB disk headroom and PID limit 64. Candidate profiles may be registered, but discovery and new admission reject unqualified shapes, including known template IDs and candidates whose only difference is PID limit.

Legacy omitted fields retain historical JSON/hashes and receipt interpretation. Explicit profile identity is bound into commands, runtime statuses, stop completion and durable owner records. Cold restart cannot resize or change the profile. This does not add a new Linux image, mutable profile registry, multiple qualified artifact tuples or mixed-profile runtime qualification.

## Validation so far

The full snapshot passed race tests for runtimeprofile 1.012 s, hostruntime 10.087 s, localhelper 6.360 s, migrations 9.606 s, HTTP 15.743 s, nodeclient 7.689 s, userclient 4.568 s, cmd/node-agent 1.014 s and cmd/vmctl 1.066 s.

The machines suite ran for 51.663 s and failed a stale expected row count after the administrative undercut test was changed to hold two one-vCPU reservations. Root corrected the expected count to two and the memory/disk undercut thresholds to 1,535 MiB. The prior fixture had used an unsupported two-vCPU/320-MiB shape; its normalization preserves capacity and quota boundary intent rather than qualifying that shape. The corrected focused admission rerun passed in 1.511 s; vet, four Linux builds and the Darwin CLI build also passed. No final source-bound or actual runtime acceptance is claimed yet.

Tests cover legacy encoding, partial/digest/resource mismatch, strict stored-profile decoding, candidate registration without discovery/admission/reservation, exact runtime status identity and synthetic aggregate resource accounting. Synthetic shapes are test inputs, not qualified runtime products.

## Remaining acceptance

Complete affected checks and exact source review, then run an actual explicit legacy-profile lifecycle through the installed helper with source-bound evidence and cleanup. Retain older legacy receipt recovery separately. Only after that bounded acceptance should the project add a reproducible package-manager Linux candidate, qualify its exact artifacts/resources and demonstrate installed software/root/data persistence through cold restart.

Original M0–M7 gates remain open. Current outer-VM observations show four per-vCPU quotas of `100000/100000`, without an observed aggregate CPU cap; no one-core aggregate limit is assumed.

A subsequent integration review identified that explicit-profile admission also needs a bound fleet-capability distinction: the legacy single-runtime backend intentionally cannot silently drop explicit profile identity. That capability work and its affected validation remain open before live profile acceptance.

## Capability and actual fixture boundary

Explicit-profile placement also requires a generation-bound fleet capability observed through the root helper and authenticated heartbeat. The node replaces this hint on each observation; missing or failed probes do not retain prior support. Control-plane checks require matching reported/qualified/capability generations. This is a scheduling hint, not an atomic backend-lifetime fence: a stale-admission window can exist during backend replacement, and the helper remains authoritative and rejects unsupported execution. No universal guarantee that every process restart changes a cgroup inode is assumed.

The `--explicit-runtime-profile` fixture keeps the initial single-manager lifecycle on the legacy omitted-field path, then configures the fleet and admits two restricted-network peers with the explicit qualified legacy shape. It checks the exact shape and canonical digest in both started receipts. Source review found the shape field order matches shared canonical encoding and the mode does not silently convert explicit identity to nil. Actual source-bound results remain pending.

Capability integration validation passed: hostruntime 7.294 s, localhelper 6.387 s, machines 51.720 s and nodeclient 7.482 s with race detection and PostgreSQL integration enabled, followed by vet, four Linux builds and the Darwin CLI build. Source was formatted in the VM and synchronized back locally. The explicit-profile harness compiles and passed source review; its actual run remains pending.

Actual run `service-split-223967a70abd` failed waiting for the explicit fleet pair to run, with verified cleanup and 341 matching tracked source hashes. Investigation found delivery compared template structs by pointer identity after profile fields were added; independently decoded equal profiles were rejected. The correction compares immutable profile values while retaining nil-versus-explicit identity. The delivery/start regression and full machines integration race suite passed (51.615 s), followed by vet, four Linux builds and the Darwin CLI build. Source review found no blocking issues; an actual rerun remains required. Parent containers, running services and firewall remained identical over the fresh interval. This attempt remains failed and does not qualify explicit profiles.
