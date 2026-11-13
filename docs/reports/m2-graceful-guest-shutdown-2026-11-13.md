# Graceful guest shutdown — 13 November 2026

Status: draft, unvalidated implementation on `codex/graceful-guest-shutdown`, based on `6c20fc8`. This work follows PR #63, merged as `a021acdbfcd4600fb5e9855907a04de011f3b240` after final review of `4fb308a727ee756c4d1ac8dbdc5155f9f142fdd5`. Its separate corrected run `138318dfd488` passed in 523.624518 seconds with cleanup, 453 hashes, 36 execs and five ownership pairs; the current parent comparison was unchanged during 16:58:45.350321–17:08:17.429838 UTC. Guest shutdown race checks passed in 7.052 seconds, with vet and build passing. Focused host and control-plane validation passed as recorded below; no live shutdown or snapshot consistency credit is claimed.

## Required distinctions

An authenticated shutdown endpoint acknowledges a request; that response alone does not prove the guest stopped, filesystems became clean, or an application committed its transactions. Clean-stop provenance must bind the exact machine incarnation and shutdown attempt, fence new platform mutations, verify guest shutdown and process termination, then fsync both retained backing images. Unknown replies, timeout, force termination or owner loss must not silently become clean-stop proof.

An offline snapshot may rely on qualified clean shutdown, but does not promise application-specific consistency beyond the application's supported shutdown behavior. Filesystem consistency and application-hook consistency remain distinct source-plan modes. No live snapshot/freeze or RAM checkpoint claim is included.

## Pending acceptance

Source review and tests must cover request authorization/capability, exact identity, shutdown acknowledgement versus completion, ordering against exec/file/PTY and lifecycle operations, deadlines, fallback provenance and immutable replay. Unsupported guests must fail explicitly or retain an honest non-clean result; no implicit consistency downgrade.

Actual testing should create unsynced buffered writes on both root and data filesystems through authenticated guest access, capture exact lengths/digests, request graceful stop, and verify clean-stop evidence plus restored data after cold boot. A peer guest must remain intact. Separately force timeout or kill to prove clean provenance is withheld; do not reinterpret host backing-file fsync as guest-cache flushing. Verify disk filesystem clean state from stopped copies using an isolated read-only check where supported, and distinguish this from application transaction consistency.

The next product deliverable is paired offline snapshot create/list/restore with quota and reference safety, followed by off-host durability. M0 independent-host/Android gates, broader M1 delivery, M3 desktop/private previews and full M0–M7 acceptance remain open. Root is the sole remote executor.

## Pre-actual source and candidate validation

Initial race checks passed: hostruntime 5.932 seconds, localhelper 6.470 seconds, serviceinstall 1.048 seconds, node-agent 1.015 seconds and CLI 1.077 seconds, with vet and builds passing. After review fixes, affected hostruntime and localhelper race checks passed in 6.609 and 6.472 seconds. Targeted real-PostgreSQL `TestStop|TestRuntimeObservations` tests passed with race and integration tags in 5.968 seconds; vet and builds passed. Guest shutdown race checks passed in 7.052 seconds. Six Python tests passed in 0.012 seconds.

Two unqualified candidates, `VVCLO5Pu` and `ldaTDOTi`, built in 46.920 and 68.078 seconds. Their root images are byte-identical at SHA-256 `d2c1e98db37714df3e917ce550a184b2de0ecca4de64ece151d60c45fd3be04d`; data images also match, as recorded in `ubuntu-candidates.json`. Guest SHA-256 is `d4bb165e98d5591245b8bd5ab89779e263ceaf9935f7eff049d758668a1a0d1c`. Matching builds are not actual shutdown qualification; no live result is claimed yet.

The filesystem checker is a bounded inspection of the ext4 primary superblock, grounded in the [kernel superblock documentation](https://docs.kernel.org/filesystems/ext4/super.html) and `fs/ext4/super.c`. It is not a full fsck, journal replay, application consistency check or proof against arbitrary filesystem corruption. Clean-stop evidence must preserve that limitation.
