# Graceful guest shutdown — 13 November 2026

Status: corrected source `8443e20` passed actual run `b273ea63c04b` in 508.995753 seconds with cleanup verified and 468 matching source hashes. PR #64 awaits final review. The earlier failed run remains retained below. This is bounded graceful-stop qualification, not snapshot, application-consistency or complete milestone acceptance.

## Required distinctions

An authenticated shutdown endpoint acknowledges a request; that response alone does not prove the guest stopped, filesystems became clean, or an application committed its transactions. Clean-stop provenance must bind the exact machine incarnation and shutdown attempt, fence new platform mutations, verify guest shutdown and process termination, then fsync both retained backing images. Unknown replies, timeout, force termination or owner loss must not silently become clean-stop proof.

An offline snapshot may rely on qualified clean shutdown, but does not promise application-specific consistency beyond the application's supported shutdown behavior. Filesystem consistency and application-hook consistency remain distinct source-plan modes. No live snapshot/freeze or RAM checkpoint claim is included.

## Pending acceptance

Source review and tests must cover request authorization/capability, exact identity, shutdown acknowledgement versus completion, ordering against exec/file/PTY and lifecycle operations, deadlines, fallback provenance and immutable replay. Unsupported guests must fail explicitly or retain an honest non-clean result; no implicit consistency downgrade.

Actual testing should create unsynced buffered writes on both root and data filesystems through authenticated guest access, capture exact lengths/digests, request graceful stop, and verify clean-stop evidence plus restored data after cold boot. A peer guest must remain intact. Separately force timeout or kill to prove clean provenance is withheld; do not reinterpret host backing-file fsync as guest-cache flushing. Verify disk filesystem clean state from stopped copies using an isolated read-only check where supported, and distinguish this from application transaction consistency.

The next product deliverable is paired offline snapshot create/list/restore with quota and reference safety, followed by off-host durability. M0 independent-host/Android gates, broader M1 delivery, M3 desktop/private previews and full M0–M7 acceptance remain open. Root is the sole remote executor.

## Historical initial source and candidate validation

Initial race checks passed: hostruntime 5.932 seconds, localhelper 6.470 seconds, serviceinstall 1.048 seconds, node-agent 1.015 seconds and CLI 1.077 seconds, with vet and builds passing. After review fixes, affected hostruntime and localhelper race checks passed in 6.609 and 6.472 seconds. Targeted real-PostgreSQL `TestStop|TestRuntimeObservations` tests passed with race and integration tags in 5.968 seconds; vet and builds passed. Guest shutdown race checks passed in 7.052 seconds. Six Python tests passed in 0.012 seconds.

Two unqualified candidates, `VVCLO5Pu` and `ldaTDOTi`, built in 46.920 and 68.078 seconds. Their root images are byte-identical at SHA-256 `d2c1e98db37714df3e917ce550a184b2de0ecca4de64ece151d60c45fd3be04d`; data images also match, as recorded in `ubuntu-candidates.json`. Guest SHA-256 is `d4bb165e98d5591245b8bd5ab89779e263ceaf9935f7eff049d758668a1a0d1c`. Those initial matching builds did not establish shutdown qualification; their failed actual attempt is retained below.

The filesystem checker is a bounded inspection of the ext4 primary superblock, grounded in the [kernel superblock documentation](https://docs.kernel.org/filesystems/ext4/super.html) and `fs/ext4/super.c`. It is not a full fsck, journal replay, application consistency check or proof against arbitrary filesystem corruption. Clean-stop evidence must preserve that limitation.

## Retained failed actual qualification

Run `173ed5a8f904` at source `d6ee33e` passed the negative case: shutdown acknowledgement, drain and sync were observed, but forced termination did not receive filesystem-clean evidence. Explicit cold boot restored the systemctl fixture state and verified the retained file hash.

The positive case also received acknowledgement, drain and sync, but the owned process did not exit within the 15-second deadline. Termination was forced, exit code was -1 and no filesystem-clean evidence was recorded. This correctly withholds clean-stop provenance but does not qualify graceful shutdown. The reason poweroff failed to complete is not yet established.

Cleanup completed and all 468 source hashes matched. The parent comparison from 17:25:51.601146 to 17:32:37.721116 UTC records unchanged current containers, services and firewall. The failed receipt remains retained; passing source tests and negative behavior do not turn this actual run into a pass. Offline snapshots still depend on qualified clean-stop provenance.

## Corrected shutdown mechanism

The original fixed `systemctl --no-block poweroff` action does not match Firecracker's x86 shutdown interface. The [official Firecracker FAQ](https://github.com/firecracker-microvm/firecracker/blob/main/FAQ.md#how-can-i-gracefully-reboot-the-guest-how-can-i-gracefully-poweroff-the-guest) states that x86 poweroff leaves the VMM alive, while a normal guest reboot with `reboot=k` terminates Firecracker through its emulated i8042 reset. The persistent runtime already supplies that kernel argument. This documents a mechanism mismatch consistent with the failed run; its discarded serial stream does not independently establish the guest's final instruction.

The correction uses normal systemd reboot, without force or skipped shutdown, behind an explicitly named Firecracker shutdown opt-in. Host acceptance remains unchanged: exact acknowledgement, owned normal process exit, no host signal, writer absence, sealed disk checks and paired bounded filesystem proofs. Corrected source checks, image hashes and actual acceptance remain pending.

## Corrected source and candidate validation

Corrected source `8443e20` was reviewed with no blocking findings. Guest race checks passed in 7.053 seconds; vet and build passed. Candidates `lEaDrOm5` and `kphnfne4` built in 75.887 and 66.627 seconds and are byte-identical, with inputs and digests retained in `ubuntu-reboot-candidates.json`.

The corrected actual result is recorded below. Source/build checks alone did not establish it, and the earlier failure remains retained.

## Final corrected actual result

Run `b273ea63c04b` at `8443e20` passed in 508.995753 seconds with 41 execs, four checked ownership pairs, cleanup and 468 matching source hashes. The negative case forced termination and correctly omitted filesystem-clean evidence. After that negative case, an explicit cold boot reached generation 2.

The corrected positive reboot-based shutdown exited with code 0 without force. Bounded primary-superblock checks reported clean evidence for the 2 GiB root filesystem and 1 GiB data filesystem. Subsequent generation-3 cold boot read back the complete 8 MiB files on each filesystem. These writes omitted explicit sync, but the run does not prove that all bytes remained dirty in guest page cache at shutdown.

Peer state was preserved. Normal deletion, released reservations and unchanged source images passed. The parent comparison covers 17:41:31.455295–17:50:28.014602 UTC and records unchanged current containers, services and firewall.

This establishes the bounded clean-stop prerequisite for the next offline snapshot implementation. It does not establish complete filesystem integrity, application consistency, actual snapshot/restore, or full M0–M7 acceptance. Final PR review remains pending.
