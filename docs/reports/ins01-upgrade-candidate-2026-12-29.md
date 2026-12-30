# INS-01 offline upgrade candidate check on 29 December 2026

The [offline candidate verifier](../signed-release-archives.md#check-a-node-upgrade-candidate-offline)
and the issuer checked the same signed compatibility fields and node agent
file requirements. **INS-01 remains open.** The offline check can reject a
candidate before staging. It cannot grant an upgrade or establish that a node
successfully changed versions.

## Test releases

The Linux amd64 run used Go 1.27.3. All publisher identities were restricted
to isolated tests. No production trust or deployment configuration changed.

| Input | Result |
| --- | --- |
| B.1 Android release at `4328c71c157462e79cd441763a595cd52b09c832` | Ordinary release verification matched the retained receipt. The candidate check refused the missing signed compatibility declaration at floor 0. Floor 1 refused the epoch. Both refusals produced empty stdout. |
| Repository round trip with the CI compatibility declaration | Verification checked all 18 archive entries. The exact current release and the reviewed immediate predecessor produced the expected distinct receipts. A higher floor refused the candidate. |
| Test publisher rehearsal at `3f062d6fa0155e32940aa0730a8934d06934ec05` | A second build reproduced the same 60,353,681-byte archive. A freshly built offline reader reproduced the ordinary verification receipt and the 769-byte upgrade receipt byte for byte. |

The rehearsal used `v0.0.0-ci`, schema 118 and epoch 0. The archive digest was
`137c0cd02918c65f4b9bbcc41de8482a154dcea6d8111bb82a927578ced9cac4`.
The reader received only the archive, detached signature, manifest and
public key as release inputs. It failed at floor 1 with no receipt. Recovery
of the test publisher after removing the temporary signer reproduced the
original detached signature. Both recovery materials shared one operator
account, so that exercise cannot demonstrate independent custody.

## Test coverage

The focused release and CLI tests passed 26 top-level cases, 107 including
subtests. Three machine-level upgrade tests passed 20 checks including
subtests. Both groups ran under the race detector. The positive checks
also exercised the [release round trip](../../scripts/ci/release-roundtrip.sh)
and compared all 15 receipt fields for a current candidate and 16 for a
predecessor.

The Android qualification candidate remains separate. It has no signed
upgrade compatibility declaration. The next installed test needs a reviewed
release pair, an authenticated control-plane catalog, an independently
retained floor and a verified rollback target. Do not copy fixture
compatibility or publisher trust into a deployment.
