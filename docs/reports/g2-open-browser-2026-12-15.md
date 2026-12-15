# G2 A6 disposition review, 15 December 2026

At `d11f934e688c4ebd7ac2db595e93398d75bc7a4d` the A6 disposition
sample contains 41 findings. The register records 13 open, 16 needing lab
evidence and 12 accepted risks.
This self-review compares source, recorded observations and acceptance
criteria. No tests or drills ran here. No finding changed status and no
independent sign-off is implied.

**The installed authorization blocker remains.** Earlier desktop denial
and local gateway tests cover parts of the requirement. Neither establishes
revocation across the installed services. The [installed matrix](../runbooks/m3-installed-fault-matrix.md)
defines the case codes below. A driver or a successful build alone provides
no installed result.

## Open

| Finding | Evidence and remaining decision or check |
| --- | --- |
| [AND-01](../security/findings-register.md#and-01) | The [managed driver contract](../runbooks/android-managed-acceptance.md) distinguishes the two-cycle gate from 100 consecutive warm cycles with the same boot, app state, input, collection and teardown receipts. No qualifying series found. |
| [AND-02](../security/findings-register.md#and-02) | The [kernel](android-kernel-readback-2026-12-14.md) and [ReDroid archive](m6-redroid-archive-2026-12-14.md) now have offline digest matches. The [capacity checks](s30-android-capacity-2026-12-14.md) used synthetic inputs. Verify build provenance and space for both the parent and guest on an eligible host before managed acceptance. |
| [BRW-01](../security/findings-register.md#brw-01) | The tunnel describes a lab arrangement. [Local HTTPS sign-in](s11-local-https-browser-2026-12-14.md) also works. Each deployment still needs its own ingress and browser trust evidence. Standalone use can leave previews disabled. |
| [BRW-03](../security/findings-register.md#brw-03) | [Reconnect fixes](s18-terminal-close-reconnect-2026-12-14.md) address a stale close. The [early reconnect test](../../internal/httpapi/terminal_relay_integration_test.go) covers a pending read. Reproduce the historical uncertain attachment with timings for ticket, lease and shell lifetime before attributing it to expiry. |
| [BRW-04](../security/findings-register.md#brw-04) | Retention has partial evidence from an [installed 1 MiB case](m3-file-stream-retention-2026-11-14.md) and [local GET and PUT after reopen](natural-spool-retention-2026-12-14.md). [Membership fixtures](s19-download-membership-2026-12-14.md) cover both directions. Still require independent guest parser review, installed interruption, revocation, retention and container-layer cleanup evidence. |
| [BRW-06](../security/findings-register.md#brw-06) | The stale-image headline misses the [15 December rebuild](desktop-rebuild-2026-12-15.md). Both disk sets reproduced with agent source `4b4fd2469`. Bind the selected release and verify persistent desktop home, cold restart, template integrity and cleanup. |
| [BRW-07](../security/findings-register.md#brw-07) | The [terminal review](m3-terminal-desktop-review-2026-12-14.md) documents offline recovery checks. Obtain installed backpressure, connection bounds, agent loss, ticket and session expiry, concurrent load and interrupted I/O results separately. |
| [BRW-08](../security/findings-register.md#brw-08) | [Broker peers and draining state](../../internal/terminalrelay/broker.go) reside in process memory. Keep the single-control-plane scope. Multiple gateways require routing, ownership and failover evidence before an availability claim. |
| [BRW-09](../security/findings-register.md#brw-09) | [Desktop observations](m3-desktop-integration-2026-11-14.md) establish browser process behavior only. Decide the required sandbox assurance level and obtain independent evidence before claiming certification. |
| [BRW-12](../security/findings-register.md#brw-12) | [Cgroup replacement](../design/node-identity-liveness.md) changes generation when device or inode changes. A restart alone does not establish that change. Record identifiers, readiness loss and time to fresh qualification on the selected installation. |
| [BRW-13](../security/findings-register.md#brw-13) | [Local echo timings](brw-13-terminal-echo-2026-12-14.md) exclude physical display latency. Define a workload, network conditions, sample count and target. Exercise native composition, conversion, commit and cancellation against a real PTY. |
| [BRW-80](../security/findings-register.md#brw-80) | The blanket claim of no recovery is stale. [Quarantine](../../internal/guestfilestream/recovery_linux.go), [targeted repair](../../internal/guestfilestream/operator_repair_linux.go) and [process interruption tests](brw80-journal-process-interruption-2026-12-14.md) cover a subset. Verify installed J2 and operator repair, including subsequent capacity reuse. Unrecognized top-level entries and staged uncertain commits still lack general recovery. |
| [SEC-08](../security/findings-register.md#sec-08) | [Deployment policy](../runbooks/preview-domain.md) requires separate browser sites. For public previews verify the actual pair, public suffix handling, delegated DNS, CAA, wildcard issuance and rotation, browser isolation and installed behavior. Keep the listener off until qualified. |

## Needs lab evidence

| Finding | Evidence and outstanding acceptance |
| --- | --- |
| [AND-03](../security/findings-register.md#and-03) | [Viewer timings](s31-android-graphics-2026-12-14.md) are synthetic. Record managed readiness, typed APK operations, native viewer and input, a stopped-source fork, identity changes, independent durable writes, cold reopen, resume and cleanup. |
| [AND-04](../security/findings-register.md#and-04) | The [startup history](../implementation-tracker.md) records separate Docker discovery timeout and root-device alias failures. Repeat the [cold-reopen gate](../runbooks/android-persistent-acceptance.md) on newly built disks with the corrected startup path and verify persistence and cleanup. |
| [BRW-16](../security/findings-register.md#brw-16) | **Blocker.** [Rerun 9](m3-lab02-step3-rerun9-2026-11-19.md) demonstrated desktop denial at `85718976`. [Local membership tests](s20-membership-revocation-2026-12-14.md) used PostgreSQL and loopback. A1 needs ordinary accounts in distinct projects and denial for machine, exec, terminal, desktop, files and previews. A2 needs live terminal and desktop removal, timed 4401 closes and refusal of new tickets. |
| [BRW-17](../security/findings-register.md#brw-17) | The headline saying the workflow never passed conflicts with [rerun 9](m3-lab02-step3-rerun9-2026-11-19.md). Preserve its historical pass. Repeat W1 on the selected release through cold restart and cleanup, separate from deliberate browser failure. |
| [BRW-18](../security/findings-register.md#brw-18) | [Process exit on a running kernel](brw80-journal-process-interruption-2026-12-14.md) covers a narrower fault. Record J1 partial read, node restart, exact replay and release, J2 quarantine and subsequent successful transfer, then the separate LW13 reboot cases. |
| [BRW-19](../security/findings-register.md#brw-19) | [Local browser closure and lease expiry](s20-browser-lifecycle-2026-12-14.md) provide separate observations. Run B1 in its own disposable workflow and verify cleanup. Immediate attach qualifies for recovery. Independently show 4409 before expiry and success afterward without renewal or release. H1 still lacks the helper payload and FM-H1 decision. |
| [BRW-20](../security/findings-register.md#brw-20) | Shared parser fuzzing leaves the independent guest boundary unverified. [P1](../runbooks/m3-fault-drivers-p1-s1-v1-n1.md) requires a guest-side refusal and evidence of unchanged guest data on the installed path. |
| [BRW-21](../security/findings-register.md#brw-21) | [The L3 client rehearsal](m3-terminal-desktop-review-2026-12-14.md) establishes buildability. L1, L2 and L3 need installed lost-reply replay with one exec side effect, one exact committed file and one consumed PTY sequence in the original epoch. |
| [BRW-22](../security/findings-register.md#brw-22) | [Stalled transfer tests](s19-download-membership-2026-12-14.md) use fixtures. A3 needs an installed membership change during active I/O, timed refusal, no partial commit and guest cleanup evidence. |
| [BRW-23](../security/findings-register.md#brw-23) | [V1](../runbooks/m3-fault-drivers-p1-s1-v1-n1.md) still needs installed gateway results and guest hit counts. V2 needs an enabled preview listener, revocation during use and a timed refusal with no subsequent guest content. |
| [BRW-24](../security/findings-register.md#brw-24) | The [project-share broker](../../internal/terminalrelay/broker.go) now queues calls. The [S1 binary](m3-client-builds-2026-12-14.md) needs an installed run at capacity showing a waiting busy project, no 4429 and an unaffected second project. |
| [BRW-25](../security/findings-register.md#brw-25) | A [broker child exited during a blocked pipe write](m3-terminal-desktop-review-2026-12-14.md). The timeout caused UNKNOWN. U1 alone remains insufficient. Capture a real installed service crash while a guest PTY write is pending, then the outcome, close, reattachment, guest continuity and duplicate suppression. |
| [BRW-26](../security/findings-register.md#brw-26) | [T2](../../scripts/lab/m3_fm_t2_browser.mjs) needs the full one-hour installed lifetime and another minute observing 4000 session_ended, correct controls and no automatic retry. Ticket expiry is a different case. |
| [BRW-27](../security/findings-register.md#brw-27) | W1 checked launch on about:blank. [Cold navigation](../runbooks/m3-cold-navigation.md) needs a pinned executor and reviewed loaded page after restart. A Firefox content process alone cannot prove navigation. |
| [SEC-26](../security/findings-register.md#sec-26) | [M6-05](../runbooks/android-managed-acceptance.md) needs installed raw access refusals, loopback-only ADB publication, guest firewall and no NIC, no host listener and failed connections from the recorded external vantage point. |
| [SEC-84](../security/findings-register.md#sec-84) | [Observer checks](../../internal/androidacceptance/observer.go) need a real managed-node observation of the guest privileged container, owned isolated VMM, per-thread IDs, seccomp and capabilities, and absence of host container runtime or container identity. This establishes placement only. |

## Accepted risk

The [owner decisions](../decisions-brief.md), [tenant disclosures](../tenant-limitations.md)
and [review triggers](../plans/completion/beyond-beta.md) bound these
acceptances to beta. They do not waive installed tests for related findings.

| Finding | Accepted boundary and reason to revisit |
| --- | --- |
| [AND-05](../security/findings-register.md#and-05) | Cancellation cannot establish package-manager rollback inside Docker. Before widening support, verify package state, hashes and cleanup after interruption. |
| [BRW-28](../security/findings-register.md#brw-28) | The helper trusts the signed issuer for start-command scalar fields. Revisit independent comparison if issuer trust changes. |
| [BRW-29](../security/findings-register.md#brw-29) | Preview discovery trusts enrolled nodes without root attestation. Reassess discovery provenance if node trust changes. |
| [BRW-30](../security/findings-register.md#brw-30) | A retrieval cutoff and batched purge leave storage, logs and backup copies possible. Avoid secure-erasure claims. |
| [BRW-32](../security/findings-register.md#brw-32) | Browser downloads buffer the entire file up to 64 MiB. Measure constrained clients before raising limits. |
| [BRW-33](../security/findings-register.md#brw-33) | A control-plane restart can lose a reply. Preserve uncertainty and avoid automatic resubmission. |
| [BRW-35](../security/findings-register.md#brw-35) | A spool may capture concurrent changes. Retries restart the same copy at byte zero. Revisit before promising atomic reads or offset resume. |
| [BRW-36](../security/findings-register.md#brw-36) | A failed CLI download can leave a partial destination and blocked kernel I/O can delay cancellation. Retrying needs a new path. |
| [BRW-37](../security/findings-register.md#brw-37) | A staged uncertain rename can consume the whole machine allowance. [Existing-name conflicts](../../internal/guestfilestream/publish_refused_linux_test.go) have a separate release path. Preserve the uncertain hold until safe recovery is proven. |
| [BRW-38](../security/findings-register.md#brw-38) | Guest root can change guest journal records. Review the trust boundary before relying on them as independent evidence. |
| [BRW-39](../security/findings-register.md#brw-39) | Shell lifetime ends at guest agent loss or cold restart. Durable session promises would require different recovery evidence. |
| [BRW-41](../security/findings-register.md#brw-41) | [Dashboard CSP](../../internal/httpapi/server.go) allows inline element styles while scripts remain same-origin. Revisit if browser policy tightens. |
