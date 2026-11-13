# Qualified Linux base profile — candidate validation, 13 November 2026

The current branch, `codex/qualified-linux-base-profile`, implements one configured base image/resource shape bound into host-generation and accepted qualification evidence. PR #47's bounded legacy profile support is merged as `84ca97e`. This increment does not introduce a mutable image registry or qualify a new product image merely through template registration.

**Actual image build, boot qualification, package installation, cold-restart persistence and reproducibility remain unverified.** The Ubuntu 24.04.5 candidate uses one vCPU, 1,024 MiB guest RAM, 512 MiB overhead, a 3,072 MiB combined root/data logical budget, 3,072 MiB disk headroom and PID limit 64. Qualification receives a separate reservation of one vCPU, 1,536 MiB memory and 6,144 MiB disk. Existing workspaces and historical owners must not be adopted into a changed base configuration.

## Implemented boundaries

The accepted qualification binds the exact shape and artifact tuple. Admission and fresh helper authorization require that configured base; candidate registration alone does not grant execution. An explicitly configured base requires an explicit command profile, including an explicit Legacy base. Historical command encoding and completion/cleanup retain their original identity.

The focused `--linux-product-candidate DIRECTORY` fixture reuses guarded disposable service setup and cleanup. It configures the fleet before the first qualification, verifies signed base/snapshot inputs, checks wrong-shape and wrong-artifact admission denial without reservations, and uses authenticated bounded CLI execution to install a previously absent package. It then checks installed software and root/data markers after a new-generation cold boot, running deletion, reservation release and unchanged source images. These are acceptance requirements implemented in the harness, not observed results yet. Unknown execution outcomes stop the fixture rather than rerun a command.

The builder uses private PID and mount namespaces and read-only chroot proc to prevent ordinary package scripts from affecting host processes or sysctls. Signed Ubuntu package scripts still execute as root: this is not a security sandbox for hostile package scripts. No parent application or firewall changes are authorized by this work.

## Validation

Race/integration checks passed for runtimeprofile (1.013 s), hostruntime (5.512 s), machines (56.936 s), migrations (9.822 s), nodeclient (7.732 s) and HTTP (16.023 s). The helper suite first failed a stale test that considered two CPUs invalid after shape generalization. The negative fixture now uses 17 CPUs, beyond the supported bound; the affected rerun passed in 6.387 s. Vet, four Linux builds and the Darwin CLI build passed.

Source review findings were resolved for receipt production, explicit-versus-nil profile identity, the fixture's owned-schema SQL assertions and its fail-fast absent-package assertion. Python harness compilation and shell/embedded-Python builder syntax checks passed. These checks do not establish runtime qualification.

The latest isolated VM observation before building reported about 43 GiB free disk and 15 GiB MemAvailable, with the managed test units inactive. This is a point-in-time preparation observation, not a sustained resource guarantee or a parent-preservation interval.

## Remaining acceptance

Run the bounded builder with pinned dependencies and retain its provenance and any failed attempts. Then run the focused candidate fixture against the exact built inputs, retain source/binary hashes and cleanup evidence, and compare a fresh parent observation interval. Compare two independent builds before claiming reproducibility; normalized image settings alone are insufficient.

Persistent forwarding after reboot, complete clean-host installation, two-host scheduling, files/PTY/desktop access and all remaining M0–M7 gates remain open. This report does not close a full milestone.

## Initial builder attempts

`candidate-7slg0Ov7` stopped before downloads: an unquoted Bash comparison interpreted the namespace identifier as a pattern. Quoting the literal comparison preserves the namespace guard. `candidate-ha4ym5XB` verified the pinned archive signature, then failed apt DNS resolution because the private builder umask left the chroot resolver file mode 0600. The resolver copy now receives mode 0644 for apt’s unprivileged downloader. Both attempts are failures, not image or runtime acceptance. A fresh attempt is in progress; package installation, qualification and reproducibility remain unverified.
