# Two-host inventory comparison and kernel provenance, 14 December 2026

**No physical pair has qualified.** The new [offline comparison](../runbooks/lw18-preinstall-inventory.md#compare-two-verified-inventories-offline)
at `518090cf6` verifies two separately pinned inventories, checks for
repeated host and data device identities and lists fields that differ.
A successful comparison always leaves host admission, physical
independence and checkpoint class verification false.

## Synthetic comparisons

The [fixtures](../../scripts/lab/test_lw18_inventory.py) temporarily supply
two synthetic identities to the in-process verifier. Production host pins
are unchanged. Both input sets pass through the single-host verifier,
including the six artifact hashes for each side.

| Input | Result |
| --- | --- |
| Same measured fields, different host, boot and device identities | Empty difference list. No raw identifiers in the summary. |
| Changed inventory, pin document or package bytes with old digest | Refused. |
| Repeated host identity, boot ID or controller serial | Refused, including a serial differing only in case. |
| Duplicate processor ID, negative ID or repeated processor field | Refused. |
| CPU flag reordering or a changing MHz counter | No processor difference. |
| Different stepping, microcode, kernel build and on-disk kernel hash with matching package evidence | All four differences reported. Package match remains true. |
| Different reviewed module archive under the same package name and version | Package match false. The [tier 2 requirement](../runbooks/lw18-two-host-lab.md#11-admission-refuse-the-host-if-any-fails) remains unmet. |

An inventory comparison cannot establish that an observed image is the
running kernel, authenticate the package indexes, measure KVM behavior or
prove different power domains. Continue to use the [hardware worksheet](hardware-admission-2026-12-13.md)
and the installed compatibility and fencing evidence for those decisions.

## Topology and full package comparison

The expanded offline suite passed 21 tests on CPython 3.9.6, 3.12.13
and 3.13.13 with warnings treated as errors. Each of four independent
changes to the reported socket, cores per socket, threads per core and
NUMA node counts produced its own difference. Nested sections and
reordered counts compared equal. Missing, repeated or ambiguous counts
prevented comparison. The same traversal now checks architecture and
hypervisor observations in nested sections. Before this correction, a
nested vendor entry or duplicate architecture could go unreported.

An additional unrelated package, a change to hold status and reordered
package rows each produced only `packages_sha256`. No package content
or digest appeared in the comparison summary. The kernel package match
remained true in these fixtures. Use the [qualification template](../lab-qualification-report-template.md)
to record host-specific evidence and separate decisions for Linux,
Android, storage and checkpoints. M0-12 still needs the two-host report
and reviewer disposition.

## CPU controls and firmware follow-up, 16 December

The offline comparison previously ignored the separate `vmx flags` line
even when both CPUs reported `vmx`. A changed control on one processor now
appears under `processors`. Reordering controls yields no difference.
An isolated change in the observed CPU revision yields only `microcode`,
while a selected NVMe firmware change yields only `firmware_rev`. Mixed
processor revisions within one host prevent comparison. All 25 synthetic
tests passed with warnings treated as errors on CPython 3.9.6, 3.12.13
and 3.13.13.

M0-01 still needs two reviewed physical inventories and independent
power targets. For each boot, retain the CPU flags and microcode readings,
KVM module parameters, API 12 and VM creation results, cgroup and network
observations, and evidence of local NVMe ownership and XFS controls.
No synthetic result establishes these facts. M0-12 still requires review
of the joint report, separate Linux, Android, storage and checkpoint
decisions, and a delivery estimate.

## Guest kernel provenance

The [Linux acquisition record](../../scripts/lab/artifacts.json) names
`vmlinux-6.1.155` from Firecracker CI's v1.15 prefix. Its recorded SHA-256
is `e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2`.
The [smoke tool](../../scripts/lab/boot_smoke.py) compares the selected
file to that digest. The digest came from the original download itself.
No guest binary was fetched or independently authenticated in this review.
The two-host comparison concerns host kernels only. [INS-10](../security/findings-register.md#ins-10)
remains open pending independently authenticated guest kernel bytes and
qualification of those exact inputs.

## Verification

A clean archive passed all 14 offline inventory tests on macOS ARM64 with
CPython 3.9.6, 3.12.13 and 3.13.13. The macOS Go race run skipped
root-owned journal fixtures. Four Go 1.27.3 tests then passed three times
each without skips in a Linux ARM64 container with networking disabled,
all capabilities dropped and root-owned temporary storage. The Linux
binary was built without race detection. These tests use synthetic runtime
generations and transition evidence.

```sh
python3 -B -W error -m unittest discover -s scripts/lab -p test_lw18_inventory.py
tests='^Test(CheckpointTransitionArtifactEnvelopeAndCompatibilityFields|EachArtifactChangeInvalidatesGeneration|ArtifactGenerationEqualityUsesContent|ArtifactsRequiredForQualificationButHistoryRemainsReadable)$'
go test -p 1 -v -count=3 -run "$tests" ./internal/hostruntime
```
