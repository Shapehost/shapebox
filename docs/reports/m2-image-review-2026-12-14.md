# Linux template and guest agent review, 14 December 2026

**M2-02 remains in progress.** The [14 December rebuild](desktop-rebuild-2026-12-14.md) resolved the agent mismatch for `5c2bfd537`. The [staged build](format4-rebuild-2026-12-14.md#retirement-refusal-build)
at `2eade2ab7` also differed from **both** 13 December templates.
The original comparison follows.
This comparison does not imply a protocol failure.

## Release and disk identity

| Evidence | Guest agent SHA-256 |
| --- | --- |
| [13 December minimal and desktop builds](desktop-rebuild-2026-12-13.md), release source `c5297202a` | `620088fb287c7af50027b6b323a232d775d9bc074c128b5a0fe2f5ec41d2feff` |
| [Installed disk run](release-n-lw8-disk-2026-12-13.md#inputs), release source `185d6fd5f` | `620088fb287c7af50027b6b323a232d775d9bc074c128b5a0fe2f5ec41d2feff` |
| Both local Linux amd64 archives at `2eade2ab7943e4bdfd46b04c99a5596268eb16e9` | `7d3f8e199ec88a0e4747c773a1ff62269bfc0c35c0fd8ee10ecf21c3ed3580e2` |

Both retained archives matched SHA-256
`30b6b556ba448386aed7c8e612af83c3e406d4a752d29c9267d4216c215c7bc3`.
Reading each archive directly found one regular `bin/guest-agent` entry,
7,952,160 bytes. Both matched the separately staged six-binary rehearsal
copy byte for byte. The intervening source changes include
[guest file streams](../../internal/guestfilestream/engine_linux.go)
and the [PTY contract](../../internal/guestpty/contract.go).

The [desktop comparison](evidence/desktop-rebuild-2026-12-13/desktop-comparison.json)
records the earlier agent for both desktop builds. All four 13 December
[desktop A](evidence/desktop-rebuild-2026-12-13/check-a.txt),
[desktop B](evidence/desktop-rebuild-2026-12-13/check-b.txt),
[minimal M](evidence/desktop-rebuild-2026-12-13/check-m.txt) and
[minimal N](evidence/desktop-rebuild-2026-12-13/check-n.txt) receipts passed
the embedded agent check. The installed disk run's manifest and checksum
list identify **minimal M**. Its root and data hashes alone would also
match minimal N. This review used retained receipts for those disks.

## Task evidence

- **Template identity and layout.** Each December build pair reproduced its
  root and data hashes. The image readback found separate writable roots
  and ext4 `/dev/vdb` mounted at `/data`, with desktop home under
  `/data/home/desktop`. The builds left qualification flags false.
- **Source immutability and persistence.** The [November minimal run](m2-qualified-linux-base-2026-11-13.md#two-peer-actual-acceptance)
  verified unchanged source images, peer isolation and root and data
  persistence after a cold start. The December disk campaign verified
  both writable disks and rechecked the pins after execution. It used
  the minimal template only.
- **Desktop runtime.** The [November workflow](m3-lab02-step3-rerun9-2026-11-19.md)
  passed 16 initial and 17 cold restart checks on the earlier release
  `85718976`. Neither December desktop build has that installed evidence.

## Source checks

At `44d9bbe80a6612312639a908773958247ee64fb5`, Go 1.27.3 on macOS ARM64
passed 26 top-level race tests without skips in a clean source archive.

```sh
go test -p 1 -race -v -count=1 ./internal/runtimeprofile ./internal/guestprotocol ./internal/guestbootstrap ./internal/guestdesktop
```

The packages contributed 3, 18, 1 and 4 passes respectively. A separate
hostruntime selection passed two artifact tests on macOS. Three required
a root-owned workspace and three were Linux-only.

The Linux follow-up at the same revision passed all eight selected
hostruntime tests with zero skips. They check artifact generation and
drift, qualification, profile hashing, disk budgets, retained image
handoff and refusal of changed or linked sources. The Linux ARM64 test
binary was cross-compiled with Go 1.27.3 and CGO disabled, without race
detection. It ran on kernel `6.8.0-100-generic` in a disposable Alpine 3
container with private temporary storage, no network and no host mounts.

```sh
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -p 1 -c ./internal/hostruntime
# On the isolated Linux ARM64 runner
./hostruntime.test -test.v -test.count=1 -test.timeout=3m \
  -test.run '^Test(ArtifactGenerationEqualityUsesContent|EachArtifactChangeInvalidatesGeneration|ArtifactsRequiredForQualificationButHistoryRemainsReadable|ArtifactDriftDuringSmokeCannotPass|ProfileHashBindsArtifactsAndUID|RestartHandoffPreservesBothRetainedImages|RestartRejectsChangedOrLinkedRetainedSource|CandidateArtifactRoleBoundsAndCombinedBudget)$'
```

The [subsequent recovery view build](format4-rebuild-2026-12-14.md#recovery-view-build)
at `5c2bfd537` retained the same guest agent as `2eade2ab7`. The new
images still need installed verification against the selected release.

## Installed evidence still needed

For the selected release, check the guest binary against the signed
manifest and verify its embedded copy in the [minimal](../../scripts/lab/m5_lab02/minimal-verify.sh)
and [desktop](../../scripts/lab/m3_lab02_fresh/candidate-verify.sh) roots.
Bind each candidate's exact manifest, checksum list and both disk hashes.
In L02, verify guest communication, package and file persistence across
cold restart, desktop home placement, unchanged source disks and cleanup.
Keep [LAB-21](../security/findings-register.md#lab-21) open for this pair.
The separate two-host G2 requirement remains outstanding.
