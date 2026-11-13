# Qualified Linux base profile — bounded acceptance, 13 November 2026

The current branch, `codex/qualified-linux-base-profile`, implements one configured base image/resource shape bound into host-generation and accepted qualification evidence. PR #47's bounded legacy profile support is merged as `84ca97e`. This increment does not introduce a mutable image registry or qualify a new product image merely through template registration.

**Single-guest and two-peer Ubuntu lifecycle acceptance, plus scoped two-build byte reproducibility, passed.** The Ubuntu 24.04.5 candidate uses one vCPU, 1,024 MiB guest RAM, 512 MiB overhead, a 3,072 MiB combined root/data logical budget, 3,072 MiB disk headroom and host VMM cgroup PID/thread limit 64. This cap bounds host VMM tasks; it is not a guest process limit. Qualification receives a separate reservation of one vCPU, 1,536 MiB memory and 6,144 MiB disk. Existing workspaces and historical owners must not be adopted into a changed base configuration.

## Two-peer actual acceptance

[Run service-split-1e3c159eceb7](evidence/m2-qualified-linux-base/service-split-1e3c159eceb7.json) passed in **342.61008 seconds** with verified cleanup and [348 matching source hashes](evidence/m2-qualified-linux-base/service-split-1e3c159eceb7-source-sha256.json), bound to source revision `8ccb5cd`. Both Ubuntu guests ran with distinct boot IDs and runtime UIDs. The fixture verified third-admission denial, root/data peer isolation, bidirectional peer-ping denial, package installation on one guest without changing its peer, cold restart to generation 2 with package/root/data persistence, both running deletions, reservation release and unchanged source images. All **25 authenticated execs** completed with exit 0, without timeout or truncation.

The fresh parent comparison from **09:41:02.698802 to 09:57:39.193834 UTC** found identical current containers, running services and firewall: [before](evidence/m2-qualified-linux-base/parent-two-peer-before.json), [after](evidence/m2-qualified-linux-base/parent-two-peer-after.json). Historical baseline differences belong to earlier observation windows and are not attributed to this increment.

This verifies the specified Ubuntu image/shape and bounded concurrent workflow. It does not qualify RAM checkpoints, desktop access, arbitrary resource profiles or the full M2 milestone. Final PR review and merge remain separate steps.

## Implemented boundaries

The accepted qualification binds the exact shape and artifact tuple. Admission and fresh helper authorization require that configured base; candidate registration alone does not grant execution. An explicitly configured base requires an explicit command profile, including an explicit Legacy base. Historical command encoding and completion/cleanup retain their original identity.

The focused `--linux-product-candidate DIRECTORY` fixture reuses guarded disposable service setup and cleanup. It configures the fleet before the first qualification, verifies signed base/snapshot inputs, checks wrong-shape and wrong-artifact admission denial without reservations, and uses authenticated bounded CLI execution to install a previously absent package. It then checks installed software and root/data markers after a new-generation cold boot, running deletion, reservation release and unchanged source images. The single-guest and later two-peer runs below observed their respective acceptance results. Unknown execution outcomes stop the fixture rather than rerun a command.

The builder uses private PID and mount namespaces and read-only chroot proc to prevent ordinary package scripts from affecting host processes or sysctls. Signed Ubuntu package scripts still execute as root: this is not a security sandbox for hostile package scripts. No parent application or firewall changes are authorized by this work.

## Validation

Race/integration checks passed for runtimeprofile (1.013 s), hostruntime (5.512 s), machines (56.936 s), migrations (9.822 s), nodeclient (7.732 s) and HTTP (16.023 s). The helper suite first failed a stale test that considered two CPUs invalid after shape generalization. The negative fixture now uses 17 CPUs, beyond the supported bound; the affected rerun passed in 6.387 s. Vet, four Linux builds and the Darwin CLI build passed.

Source review findings were resolved for receipt production, explicit-versus-nil profile identity, the fixture's owned-schema SQL assertions and its fail-fast absent-package assertion. Python harness compilation and shell/embedded-Python builder syntax checks passed. These checks do not establish runtime qualification.

The latest isolated VM observation before building reported about 43 GiB free disk and 15 GiB MemAvailable, with the managed test units inactive. This is a point-in-time preparation observation, not a sustained resource guarantee or a parent-preservation interval.

## Initial image builds and comparison

Both initial builds exited successfully: [candidate-y47TkbGH inputs and image hashes](evidence/m2-qualified-linux-base/candidate-y47TkbGH/SHA256SUMS) and [candidate-cR2tRxzc inputs and image hashes](evidence/m2-qualified-linux-base/candidate-cR2tRxzc/SHA256SUMS). Their installed package sets match. Both data images have SHA-256 `93016547743b9765a209c4634e29a80074b6d842d4a900d41fe0599d337aef17`.

The root images differ:

- First: `0ca05f341f956a5348790b508507f392b1c3fd7c77794acdb9ee44e41b7d2109`.
- Second: `fd63037b0468f5664aea5a0b6bdd362f4d0e46c468c366054836fd48ebe87c03`.

Comparison of 5,082 source-tree entries found content/mode differences only in `var/cache/ldconfig/aux-cache`. Image inspection also found build-time ctime differences on `/etc/os-release` inode 126, despite fixed atime, mtime and creation time. These observations explain concrete differences to investigate; they do not prove that these are the only differing image bytes. At that point a normalizer was still required. The later two-build result below supersedes that historical reproducibility status.

Actual fixture [service-split-37393c00ff32](evidence/m2-qualified-linux-base/service-split-37393c00ff32.json) failed with verified cleanup after qualification and guest boot. The control plane's runtime-observation validator still required legacy cgroup limits and rejected the candidate receipt. That production defect was subsequently corrected; this failed attempt did not reach package installation, cold restart or deletion acceptance. The [failed-run source manifest](evidence/m2-qualified-linux-base/service-split-37393c00ff32-source-sha256.json) is retained separately.

The corrected full machines race/integration suite passed in 56.243 seconds, followed by vet, four Linux builds and the Darwin CLI build. Its regression covers candidate runtime observations, stop, restart and cleanup after artifact-policy revocation. The failed actual run remains bound to the earlier `05dda9c` revision through 346 source hashes; these later checks do not retroactively change that failure.

The fresh parent comparison from 09:09:47 to 09:13:35 UTC found unchanged containers, running services and firewall: [before](evidence/m2-qualified-linux-base/parent-first-runtime-before.json), [after](evidence/m2-qualified-linux-base/parent-first-runtime-after.json).

The normalizer's read-only code review found no blockers. The later independent-build and runtime results below supersede the earlier pending status.

The harness previously returned candidate evidence only on success, losing intermediate steps on an exception. It now records completed milestones into the outer result by reference, including qualification, admission, observed Running, package installation, restart and deletion. A partial milestone record never sets the overall pass flag. The later actual runs exercised this reporting path.

## Remaining acceptance

Complete final revision review and PR merge. Preserve the exact tested artifacts and the scoped reproducibility comparison; broader host/toolchain reproducibility, mixed-image fleets, checkpoints and desktop behavior require separate evidence.

Persistent forwarding after reboot, complete clean-host installation, two-host scheduling, files/PTY/desktop access and all remaining M0–M7 gates remain open. This report does not close a full milestone.

## Initial builder attempts

`candidate-7slg0Ov7` stopped before downloads: an unquoted Bash comparison interpreted the namespace identifier as a pattern. Quoting the literal comparison preserves the namespace guard. `candidate-ha4ym5XB` verified the pinned archive signature, then failed apt DNS resolution because the private builder umask left the chroot resolver file mode 0600. The resolver copy now receives mode 0644 for apt’s unprivileged downloader. Both attempts are failures, not image or runtime acceptance. Later successful builds and runtime results below supersede this historical pending state.

## Two-build reproducibility result

Fresh builds `candidate-LPSbFy2r` and `candidate-eKrRQUlY` produced byte-identical root and data images with matching builder, normalizer, guest-agent and package inputs. Root SHA-256: `28d5b7add78dee23a9dedd18e9ee495f0f2ac489166a5bc414bccd2b824ca355`; data: `93016547743b9765a209c4634e29a80074b6d842d4a900d41fe0599d337aef17`. The comparison is scoped to two independent builds on this pinned lab toolchain, not arbitrary hosts or versions. Both images passed pre/post-normalization filesystem checks. Earlier normalized builds differed only in 828 ordinary inode access-time fields and their checksums; the final normalizer explicitly canonicalizes those fields as well. All other bytes remain protected by the preservation digest. See [comparison](evidence/m2-qualified-linux-base/reproducibility-comparison.json). Corrected single-guest and two-peer runtime results are recorded below.

## Single-guest actual acceptance

[Run service-split-639c458e9cdb](evidence/m2-qualified-linux-base/service-split-639c458e9cdb.json) passed in **227.617115 seconds**, with verified cleanup and [348 matching tracked source hashes](evidence/m2-qualified-linux-base/service-split-639c458e9cdb-source-sha256.json) at product revision `f1ccb13133a7d921322b23596615055c721f42b2`. It qualified the reproducible root/data digests, denied wrong-shape and wrong-artifact admission without reservations, installed and executed previously absent `hello=2.10-3build1` through authenticated CLI exec, and retained that package plus root/data markers across generation 1 → 2 with a changed boot ID. All seven execs completed with exit 0 and no timeout or truncation. Running deletion released reservations and preserved immutable source hashes.

Parent containers, running services and normalized firewall were identical from **09:30:27 to 09:35:37 UTC**: [before](evidence/m2-qualified-linux-base/parent-pass-before.json), [after](evidence/m2-qualified-linux-base/parent-pass-after.json). This covers the fresh interval only. The later Ubuntu two-peer run supplies separate concurrent acceptance evidence.
