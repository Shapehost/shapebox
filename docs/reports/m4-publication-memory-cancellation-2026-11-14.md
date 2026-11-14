# Cancellation/drain after node OOM — 14 November 2026

Run `service-split-2c5e2cd4644e` **passed** at frozen source `178f2067c307817d4f2e2f76db34368340a0bcb4` in **634.097389 seconds**, with 47 guest commands and verified cleanup. It qualifies cancellation requested while the exact node was frozen, followed by attributed OOM, automatic recovery and matching drain/release acknowledgments. It is not an interruption after draining had already begun. See the [procedure](../publication-memory-cancellation.md).

## Source and artifact validation

Native and actual isolated Linux checks passed 52 fixture tests and 11 memory tests. Source review found no blockers. Regression coverage includes exact cancellation binding, nanosecond-preserving timestamp ordering, absence of a conflicting verified-success path, parent-directory fsync of the cleanup key plan and failure-time pidfd cleanup. All 683 delivered hashes matched before and after. Logs, complete source manifest and runtime evidence are retained in [the evidence directory](evidence/m4-publication-memory-cancellation/).

All 601 product/module files matched the accepted `/opt/agents-cloud-lab/publication-final-81ef6f21b4f5` build before verified binary reuse. Node SHA256 remained `4e076a210a1b8ba5fc39457373c0cbc7ae115cc954cb08fbc6740daff269afcf`; the pinned guest remained `d6f4b1735d1d56fcf7bcbf7f27933ad42cf3ce0e2384e23e4cee65e72a5a974e`. The observer and cancellation cleanup binaries were built from delivered source and recorded respectively as `f880124f0125cbfb1d8db9c9c8d7262b032436a4619d0061de887b0d24619548` and `171dad202b2f5f59f41a12a21517b54ce5ac19a616056354f6836e9e8e3feb72`. No Go product behavior changed in this increment.

## Cancel-first boundary and attributed OOM

Publication `44dcf165acf006bf9df1bace39f3c162` had the same observed 8 MiB chunk before and after exact-node suspension, with no manifest. Its immutable command hash was `36ace60ea1470798c21068a489bcc2a64d1f5ffa2583652eb498b12980942603`. The fixture requested and replayed cancellation operation `670f7d63d0f56628a13f91f10e5442fb` while the worker remained frozen. Pending source/staging/remote holds and deletion fencing were checked before inducing OOM.

The victim was PID29559/start ticks `1715652`, UID61002. Original cgroup identity was device28/inode13906, with retained event descriptor device28/inode13938. Its `oom_kill` counter changed 0→1; `oom` changed 0→2 and group-kill stayed 0. Cursor-bounded kernel records identified `CONSTRAINT_MEMCG`, the exact node PID/UID and service paths, followed by a matching killed-process record. The original pidfd exited and the stress child was reaped after **0.120258459 seconds** from pressure authorization. That duration is not service restart latency.

The 256 MiB node limit, zero swap, `OOMPolicy=stop`, group-kill setting0 and node OOM score0 remained unchanged. SIGSTOP plus an OOM-protected child deliberately selected the node; the child had a 384 MiB allocation ceiling and approximately 15.66 GB VM memory was available before pressure. This is not evidence of natural worker memory exhaustion or production sizing.

## Drain, release and exact-key disposal

Exactly one automatic restart recovered PID29791/start ticks `1717268`, with recovery-window restart count 0→1. Node identity, advancing heartbeats, helper/gateway identities and configuration were preserved. The same cancellation reached `canceled_dispatched`; the fixture verified the immutable publication journal and exact node/CP cancellation object, matching drain timestamps, ordered request/drain/release times, helper release and final acknowledgement. Verified-success result/completion/release records were required to remain absent for this cancel-first case. The generic process-recovery receipt remains publication-unqualified by itself; the enclosing cancellation checks establish this bounded result.

Source and staging holds were released after drain. The 3072 MiB remote charge and cleanup requirement remained held at that boundary. Before allowing local source deletion, the fixture fully hash-verified the original source pair, recorded its 40 known chunk hashes, and fsynced both the private cleanup record and protected containing directory.

After the paired local restore/lifecycle checks, explicit fixture disposal deleted **one present object** and checked all **41 known keys** absent. Only then did the disposable fixture release its remote charge. The earlier callback receipt retains `remote_charge_retained=true`, while the later disposal result records release; they describe different boundaries. The historical `remote_cleanup_required` flag is not a claim that product GC ran. **No remote reconstruction or remote boot was attempted.** This is exact-key lab disposal, not production retention/GC qualification.

Final completed-plan replay preserved PID29969, observed immediately before replay. Initial PID28971 and deliberate paired-admission restarts are recorded separately from the automatic OOM recovery. Generated configuration and root0600 credential file identity remained unchanged, without recording secret contents or hashes.

## Preservation and remaining gates

All 683 source hashes matched afterward. Current parent containers, running services and normalized firewall state matched between 05:50:47Z and 06:03:09Z; VM network state was preserved. Disposable node/helper units and installation state were removed; PostgreSQL and local storage remain active and DATA remains root0700. The harness exited successfully with the pressure child reaped.

This was the first live attempt for this cancellation increment. Mid-drain interruption, import OOM, independent storage, natural memory sizing, complete retention/GC and compressed-v2 qualification remain separate gates. The next architectural priority is generation-bound helper resource evidence and CP capacity/admission ceilings; its implementation is isolated and not deployed. Full M0–M7 remains open.
