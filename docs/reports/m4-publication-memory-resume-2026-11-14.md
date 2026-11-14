# Publication OOM-resume acceptance — 14 November 2026

Run `service-split-f3455a78c8b4` **passed** at frozen source `aadbccf4703d39654f0c6e117e4f3c87e5a3b230` in **1181.551427 seconds**, with 47 guest commands and verified cleanup. It qualifies the observed same-publication resume after forced, kernel-attributed node OOM in the isolated local lab. It does not establish natural workload memory sizing or off-host durability. See the [procedure](../publication-memory-pressure.md).

## Source and artifact validation

Native and actual isolated Linux runs passed 44 fixture tests plus 11 node memory tests. The final source review found no blocking findings. The optional expected-victim gate is covered before allocation; failure paths cover exact pidfd resumption and closure, including an unexpected resume error. Both delivered source checks matched all 681 files. The complete source manifest and Linux logs are retained in [the evidence directory](evidence/m4-publication-memory-resume/).

All 601 product/module files matched the previously accepted `/opt/agents-cloud-lab/publication-final-81ef6f21b4f5` build before reuse of its verified node, CP, CLI, guest and reconstruction binaries. Node SHA256 was `4e076a210a1b8ba5fc39457373c0cbc7ae115cc954cb08fbc6740daff269afcf`; the pinned guest remained `d6f4b1735d1d56fcf7bcbf7f27933ad42cf3ce0e2384e23e4cee65e72a5a974e`. The observer was built from the delivered source and recorded as `5c8a2e03028f6e8f1873f5617d9b285da2704a0c2bd47a3138974b021471187e`. This is a harness increment; no new Go product behavior is claimed.

## Frozen boundary and attributed interruption

Publication `1efa31f6be02a90ace104d164fe27d25`, operation `2da1316542ae3807252a019c1e9bc4a9`, had the same observed 8 MiB chunk before and after exact-node suspension, with its manifest absent both times. The prepared journal command hash was `1312526f144a521513b8f4f3cab9cf457ce5b5b7870b9c749b44e2eb5ddfe635`. Pending remote/staging/source holds and snapshot deletion fencing were verified before pressure.

The victim was node PID26685, start ticks `1550455`, UID61002. Original cgroup identity was device28/inode12975; the retained event descriptor was device28/inode13007. Its `oom_kill` counter changed from 0 to 1, while `oom` changed from 0 to 2 and group-kill stayed 0. Cursor-bounded kernel records identified `CONSTRAINT_MEMCG`, the exact victim and node service paths, with a matching killed-process record. The original pidfd exited. The bounded pressure child was reaped after **0.109766874 seconds** from pressure authorization; this is not service restart latency.

The node kept its configured 256 MiB memory limit, zero swap, `OOMPolicy=stop`, `memory.oom.group=0` and node `oom_score_adj=0`. The test deliberately used SIGSTOP and a protected stress child, with a 384 MiB allocation ceiling and approximately 15.64 GB available VM memory before pressure. It did not change the node's OOM score or claim a natural allocation failure.

## Recovery, terminal receipts and disposal

Exactly one automatic restart recovered PID26918/start ticks `1552049`, with the recovery-window restart count 0→1. Enrolled identity was preserved and heartbeat sequence advanced. Helper/gateway identities, generated configuration and credential file metadata were preserved. The immutable publication command and prepared receipt remained identical.

The same publication reached released state with matching durable result, CP completion, helper-release receipt and final acknowledgement. The saved manifest and command agreed with control-plane dispatch records. Source/staging holds were released while the remote charge remained held. The publication wrapper's `recovery_completed=true` records these terminal checks; the nested generic process-recovery receipt deliberately keeps `publication_recovery_qualified=false` because that helper alone does not qualify publication recovery.

Paired local restore and cold restart passed. After local source-pair deletion, the verifier reconstructed the 3 GiB logical pair and verified full disk hashes against manifest `3815c72a3326adaa6e7fc55aebde9f41c020186e77395c2cb407ca442391a182`. The reconstructed remote disks were not boot-tested; the separate local restore was. The fixture deleted 41 exact known objects, verified cleanup, removed scratch data and then released its disposable remote charge.

The paired admission tests deliberately restarted the node outside the OOM recovery window. Final completed-plan replay preserved PID27712, observed immediately before replay; it does not claim uninterrupted PID continuity from initial PID26079. Configuration and root0600 credential identity remained unchanged, with no credential contents or hashes recorded.

## Preservation and remaining gates

All 681 delivered source hashes matched afterward. Current parent containers, running services and normalized firewall state matched between 05:23:07Z and 05:45:18Z; VM network state was preserved. Disposable node/helper units and installation state were removed. PostgreSQL and local object storage remain active; DATA remains root0700. The pressure child was reaped and the harness exited successfully.

This was the first live attempt for this OOM-resume increment. Cancellation/drain under OOM, import interruption, independent storage, natural memory sizing, ancestor/helper capacity and managed compressed-v2 qualification remain separate gates. The next cancellation fixture is prepared and reviewed locally but has not been deployed or qualified. Full M0–M7 remains open.
