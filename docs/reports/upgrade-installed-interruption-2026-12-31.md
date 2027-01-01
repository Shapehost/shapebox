# Installed upgrade interrupted after the swap

On 31 December 2026 two disposable Ubuntu guests tested what happens
when the installer replaces the files but the supervisor withholds
permission to start the candidate. **Both services stayed stopped and
admission stayed closed.** The original attempt remained occupied.
The run lasted 238.527 seconds. It used the same signed ci.4 and ci.5
test packages as the [successful forward upgrade](upgrade-installed-forward-inventory-2026-12-31.md).

## Scope

The `ins01interrupt` build at `097c8615f` requires a separate approval
from the isolated operator. The supervisor only injected the refusal
after the normal installer synced the seventh stage and the observer
checked the swapped files. The installer returned a recovery error.
Both exchanges ended and the supervisor waited for the installer to
exit before reviewing the stopped installation.

The intervention occurred at a known boundary. This rehearsal did not
simulate a power cut, reboot the machine or attempt to resume the
installation. The test signing identity has no deployment role.

## Observations

| Check | Result |
| --- | --- |
| Source | Cordoned, drained and empty. Linux microVM boot, block access, restricted networking, DNS, HTTP and TCP 443 passed. |
| Grant | Eight issuer checks passed in 11,755 ms. Both parties matched the request. The controller delivered the separate decision in 1,162 ms. |
| Journal | One plan and seven linked stages through `swapped`. No later stage or terminal receipt. |
| Files | Both release identities, three replacement files, the target executable and their expected backup forms matched. |
| Systemd | The supervisor retained references to the original two units across installer exit. Stopped transitions and cgroup observations matched. Both units were inactive with zero restarts. |
| Ownership | The owner slot was occupied. The locked readback matched the original grant and consumed intent. No new admission was allowed. |
| Reporting | The heartbeat and sequence remained unchanged across two samples. No report marker, acknowledgement or settlement audit appeared. |
| Teardown | The operator logged out and its session was revoked. Test media were unmounted. Both guests exited successfully. |

The first attempt exposed an incorrect expectation about the previous
installation receipt. A second attempt reached the swap but the parent
could not attest the stopped services after the installer exited. The
successful version retained the unit references in the supervisor before
withholding permission. It checked the original observations again after
the child returned. Neither earlier attempt counts as a pass.

## Verification

A separate reader checked the Ed25519 signature with the runtime public
key. It checked the 1,905-byte plan and reconstructed the canonical bytes
and links for each stage against the stopped data disk. It verified the
39 control records and 12 evidence files again after cleanup.

| Record | SHA-256 |
| --- | --- |
| Test executable | `a436dfc23205425095ba4d39cf28921551ae3b14c7cac88250da3ecb83ae7777` |
| Source manifest | `2f2b4a293b977e2567cf0e88a5a9ff42bbb584f4f84fae2b99958e16859ebf26` |
| Target manifest | `edc4468d91b6d100e1db96a90ddca95bede6a7f9e2d00f89b38cc9077e3c0092` |
| Grant admission | `25bdecbc9aa8e66cb392227891df41d869b124c54ea5dfcadecf2dd6d79ffa22` |
| Signed authorization | `a3a3c8fa73df8bc9fee050c4f830067d8515aed8a2f0780c5611460ae87bea11` |
| Upgrade plan | `23f77c8dafe92eed8dfd43ea6ebfee9333f80c5c6b53c2b60792316db66d9aac` |
| Swapped journal record | `9e461f641ced406d428da236c3755817f723649d125ac8375543f52107d77bbb` |
| Interruption observation | `7d93d987809802c4f349af36f82bd9aa5c81ae9ae6b3f6f904c86423d6afdf6f` |
| Verification record | `d958c6c6752ad835932a237e69195056003a61cbff5758bc565d1f305e6aeb49` |

The focused race tests on Linux amd64 used a network-isolated test
container. The following selection exercises the interruption checks
without launching a guest.

```sh
go test -count=1 -race \
  -tags 'integration ins01vm ins01cycle ins01eligible ins01launch ins01interrupt' \
  -run '^Test(UpgradeUnitReferences|INS01(Interrupt.*|PeerInterrupt.*))$' \
  ./internal/serviceinstall ./cmd/shapebox
```

## Remaining work

The [1 January recovery rehearsal](upgrade-installed-crash-recovery-2027-01-01.md)
subsequently recovered an occupied attempt at this boundary and verified
its durable `rolled_back` receipt. The limits below describe the original
31 December observation.

[INS-01](../security/findings-register.md#ins-01) remains open. Recovery
needs a separate authorization for this occupied attempt, verification
of the restored files and services, and one durable rollback outcome.
The [automatic rollback](upgrade-installed-rollback-2026-12-31.md)
started after a different stage. Neither run establishes general crash
recovery or delivery of the final report to the control plane.
