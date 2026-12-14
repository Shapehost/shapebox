# Release N offline installer review, 14 December 2026

**A matching digest alone could pass the fixture review for an artifact
too large for installation.** At `1fe004ac0` the [format 4 reviewer](../../scripts/lab/release_n_lab02_install_v4.py)
checks the existing Go limits even when the optional host snapshot and
desktop smoke profile are absent. It also refuses an unapproved `initrd`
in a non-restore fixture, including a dangling symbolic link.

## Agreement with the installer

| Input | Existing requirement | Offline review |
| --- | --- | --- |
| Node agent | [Preflight](../../internal/installer/preflight.go) accepts 1 byte through 512 MiB | Read the agent length from the verified release manifest for every review. Compare a supplied snapshot against the same length. |
| Firecracker, jailer, kernel, initrd | [Runtime](../../internal/hostruntime/artifact_bounds.go) permits at most 512 MiB each | Check file size before hashing each candidate. Keep the two fixed runtime pins and the release bootstrap comparison. |
| Root and data disks | Disk budget depends on the selected shape | Keep the 6144 MiB combined check for the optional desktop profile. No desktop budget inferred without that profile. |
| Restore selection | [Format 4](../runbooks/release-n-format4.md) includes the initramfs exactly when restore is selected | Refuse a leftover file on a fresh non-restore review or replay even if approval bytes are unchanged. |

## Regression evidence

The [synthetic fixtures](../../scripts/lab/test_release_n_lab02_install_v4.py)
previously accepted an unchanged non-restore replay with an extra initramfs,
an oversized agent without a preflight snapshot and four oversized runtime
files without a smoke profile. The size cases now accept 512 MiB and refuse
one byte more. The agent case substitutes a verified build record and varies
the manifest length. Runtime cases use sparse files and substitute the
candidate digest to check that oversized inputs never reach hashing.
Separate tests cover changed candidate bytes, mismatched restore archives,
boot and device substitutions, weak permissions and replay with changed
inputs.

## Verification

A clean archive of `1fe004ac0` on macOS ARM64 passed 33 tests each on
Python 3.12.13 and 3.13.13. Eight Go 1.27.3 tests passed with race
detection, including the CLI flags and both Python comparisons with the
Go service installer. The latter used the local plan verifier compiled
from that archive.

```sh
python3 -I -B -W error scripts/lab/test_release_n_lab02_install_v4.py
export SHAPEBOX_TEST_PYTHON="$(command -v python3.12)"
export SHAPEBOX_TEST_PLAN_REVIEW="$PRIVATE_DIR/release-plan-review"
go build -trimpath -o "$SHAPEBOX_TEST_PLAN_REVIEW" ./scripts/lab/release-plan-review
chmod 0700 "$SHAPEBOX_TEST_PLAN_REVIEW"
tests='^Test(InstallerRejectsAmbiguousOrApplyModes|InstallerRemovedInventoryModesNameTheReplacement|ServiceInstallFlags|ReleaseNServices|ReleaseNPlanReview|PlanPassedSnapshotMustMatchArtifacts|ConfigStrictPrivateAndExplicitPolicy|StatusPriorityAndNoReadiness)$'
go test -p 1 -race -v -count=1 -run "$tests" ./cmd/shapebox ./internal/serviceinstall ./internal/installer
```

Use a new private directory for `PRIVATE_DIR`. The rehearsal used synthetic
files only. It establishes no approval of a candidate, installed host or
device. The [live install](../plans/completion/delegation.md#l01) still
requires independently reviewed inputs and an authorized installation.

## Control plane packaging

At `42fd50a7f`, the [layout](../../scripts/lab/release_n_lab02_install_v4.py)
projects the four verified control plane packaging hashes into
`control_plane.packaging_sha256`. The [builder](../../scripts/lab/release_n_build.py)
already checked these pins. The earlier review named only the primary
unit and sysusers paths and indirectly bound the hashes through the
build record. Reviewers can now compare the exact four file hashes
without reconstructing them. A prior layout digest fails replay.

The [fixture tests](../../scripts/lab/test_release_n_lab02_install_v4.py)
compare the projected values with the checked-in files and the manifest.
Direct layout tests refuse a missing or changed hash for each file and an
extra unit. The old layout accepted all eight missing or changed entries
when called directly. The full review already required the verified record.

A separate offline check of the [retained 47b436e89 build](format4-rebuild-2026-12-14.md#joint-network-rehearsal-build)
reconstructed the record with `check_release` using its published report
digest. The four projected hashes matched the corresponding regular files
in the archive and in the current packaging tree. Each archive member had
mode `0644`. This check called the layout directly with synthetic node
inputs. It made no claim about a target machine.

On macOS ARM64 all 35 v4 review tests passed under both Python 3.12.13
and 3.13.13. Python 3.12 also passed 18 staging, 9 ticket fixture, 12
ticket channel and 18 builder tests. The builder's opt-in rebuild was
skipped in this selection and [verified separately](format4-rebuild-2026-12-14.md#independent-real-build-and-bootstrap-checks)
on the older source. Go 1.27.3 passed three shipped packaging tests and
the service plan, services and smoke profile comparisons under the race
detector. No runtime configuration or historical pins changed.
[INS-07](../security/findings-register.md#ins-07) still requires product
installer support and verification of the selected build. The
[11 December drill](r8-fresh-install-drill-2026-12-11.md) created the
service account with an absolute sysusers path and verified the active
unit under that account. The [13 December drill](r8-fresh-install-drill-2026-12-13.md)
verified startup, TLS health, service restart after reboot and final
shutdown on Ubuntu 24.04.5. Both used manual control-plane installation.
