# INS-01 disposable first authorization on 30 December 2026

**Two isolated Linux guests passed cancellation, first authorization
and replay with the optional execution worker disabled.** The
worker-enabled configuration still needs a safe observation window. This test stopped before publishing an upgrade intent.
INS-01 remains open.

## What ran

Each attempt used a fresh Ubuntu 24.04 KVM guest. The
[test-signed R1 and R2 archives](upgrade-installed-pair-2026-12-30.md)
and public publisher were unchanged. The installed helper and node ran
R1 under systemd. The R1 verifier also checked the extracted R2 control
plane and CLI. The R2 CLI migrated a new PostgreSQL 16 database to
schema 118. The migration role lost login access before enrollment.
A separate runtime role served the local control plane. The test
database started at security epoch zero.

The [opt-in test](../../cmd/shapebox/upgrade_issue_ins01vm_linux_test.go)
used the same database,
fresh platform-admin session and disposable execution signer. The HTTP
handler ran in process. There was no listening authorization endpoint.
The fixture supplied two in-memory witnesses, a separately pinned
proposal and an empty issuing history. These witnesses simulate separate
authorities inside one guest. They provide no independent production trust.

## Refusals and the execution worker

The first guest timed out at plan review before installation. On the next
guest all five installed checks passed, then the issuer observation was
lost before it opened a first-grant lease. All eight independent SQL
counts remained zero. Two more fresh installations refused at the last
first-grant check. An unchanged enrollment identity alone did not establish
a stable agent directory.

A metadata-only trace in the fourth guest saw three replacements of
`exec-retention.json` in a five-second interval and another during the
1,232 ms first-grant check. The enrollment identity and accepted heartbeat
stayed stable during the check. The [execution worker](../../internal/nodeclient/guest_exec.go)
runs even on an empty node and [persists its rejection floor](../../internal/nodeclient/exec_retention.go)
before collecting acknowledged identities. The replacement changes the
directory stamp checked by the [locked reader](../../internal/serviceinstall/upgrade_genesis_data_linux.go).
This trace establishes a conflict on the measured run. It cannot identify
the cause of every earlier refusal.

Keep the rejection floor, stamp checks and observation cancellation in
force. Both passing guests specified `exec_reconciliation: false` in their
original plans. Automatic qualification, lifecycle and runtime reconciliation
remained enabled. No live service was stopped or reconfigured to create the
window.

## Verification

The first pass at `7b77ff492055adf6a7b74b5c036c3ba3aa158e9e`
used the pre-rename data root. A repeat at
`3279daffc2e07a8aea9762b62b8e6d6c2d1e56d8` used the documented
`/var/lib/shapebox` root. One attempt at the new path timed out at
the plan review before installation. A fresh guest passed all checks.
The trace was quiet during both the first-grant check and the authorization
test in each passing guest.

| Fixture | First-grant check | Authorization test |
| --- | ---: | ---: |
| Original | 1,936 ms | 6,869 ms |
| Documented data root | 1,512 ms | 6,624 ms |

- Checked both signed releases, restricted networking, the running helper
  and node, Linux readiness, current enrollment certificate, original
  installation receipt and absence of retained machines. An altered
  certificate pin failed the live check.
- Approved a helper-only artifact change on a cordoned node. An otherwise
  valid request with a different key received HTTP 409 before acquiring
  a verifier. No authorization rows or audit event appeared.
- Held the audit chain head, observed PostgreSQL waiting on that lock and
  confirmed a separate DATA lock could not be acquired. Canceled the
  observer. The lease closed once, DATA became available and the transaction
  left no grant, issuing head, outcome or authorization audit event.
- A fresh observation issued one 600-second class (ii) grant. The
  [installed verifier](../../internal/serviceinstall/upgrade_issue_ins01vm_linux.go)
  checked the signature, release, generation and floors. An altered
  authorization, wrong manifest and omitted state-writing acknowledgement
  were refused. The acknowledged projection retained the rollback refusal.
- Reconstructed the successor head from the pinned prior and signed
  response. Replayed without a new verifier. The bytes matched. SQL
  contained exactly one head, one grant, one open unreported outcome
  and one successful authorization audit event bound to the operator,
  session, node and envelope digest.
- The six installed checks passed. Heartbeats advanced from 1 to 2, 4
  and 5. Installation replay retained both original service invocations
  and zero restarts. There was no upgrade journal or installed R2 agent.
  Each VM powered off and its disposable disks were removed.

| Evidence | SHA-256 |
| --- | --- |
| Original test executable | `042ea71b2a89009b8d812009b6b2ffac0648e367d4ec8023b71c8fabcf28b2ac` |
| Reviewed R2 control plane | `7c830bfe124566307936b9e2567ff8d22dd97013ef3185ae22dac223b2d4fc95` |
| R2 manifest | `b584882e3bc208b1e9ffb8085793665986b23414130ea91e009f48ce07931b5f` |
| Worker-enabled trace review | `ced3c8ea51f6e4208687dd9ffd97619839f1c8058c83d214d010a33ffeb9928d` |
| Worker-enabled cleanup | `8da12941b8e4bf7a78a7887e9cf7c37deff542b0ac97f630d1e298bb28e9f84f` |
| Original result | `0a90c893a780afb2ff77baf07a38f6fd34a441bdb198a036b8dae8886a6b1c43` |
| Original review | `f27f0de88466dfd0d02d2d7cea5fe9e6330238453ce0b7d0fd97a9322e1ae758` |
| Original cleanup | `b15e18f9053382dbcb1451d8c5d6d000652c26f74b63e84335b0c075e196c04d` |
| Documented root test executable | `d49dac8a473d03131fecf1ab25db9ce7b2fcc05b743dab3e151dd5cb22e8db00` |
| Documented root result | `9c80d18be449acfc7f312c38b76843834817a578cbd5f37d4ef8ae194cb9c4c6` |
| Documented root review | `089db0a6bb16d627d4f1840860bb006d6043ce7095f158a423de2e3462ac0e2f` |
| Documented root cleanup | `1b21d09ecc85a9ecf0ef088ecfb76f941cea28b65b8c1e1db7143f2a87d5c8b1` |

## Compare the committed receipt to an independently reconstructed entry

A fresh guest used the same two releases, the documented DATA path and
the worker-disabled plan. The tagged test at `4e746117ed368c95376bffd7c0d11ce5f9bb12b3`
read the single authorization with `machines.ReadUpgradeIssuerSnapshot`
under the runtime role. The expected row came from the approved actor,
request key digest, original installation and verified reply. The
database did not choose the expected head.

The verifier locked DATA again, watched the agent directory, held both
process identities and checked the installation before and after the
comparison. Fresh guest-local inventory and issuer witnesses answered
11 distinct challenges. A changed request key failed after four
challenges. A changed history entry paired with that key failed after
three. The original entry and slot matched after four further challenges.
Both negative cases used in-memory inputs and left SQL untouched.

The grant test, including cancellation, issuance, replay and receipt
checks, took 8.700 seconds. All eight final SQL counts were one. The
heartbeat sequence advanced from 1 to 2, then 4 and 5 across the
observations. The helper and node kept their original service invocations.
Installation replay succeeded, both services stopped and the disposable
storage was removed. The guest ran for 205.31 seconds.

This confirms correspondence in one isolated guest. It cannot establish
independent operator custody, continuity between observations, absence
of later revocation, or permission to consume the grant. No installed
upgrade journal or candidate was created.

| Receipt comparison | SHA-256 |
| --- | --- |
| Test executable | `006874fd78d6b3a339e0e40f5091107daa8a9cf8d39588628e0b6cc04c9477a6` |
| Result | `de0baf5d7313dfe3fdfb3466b49460222b417d214f9ff09d42fb7c80f6efea37` |
| Review | `c0889c0aa3e7c0071996b0059b99995ec1538689b214b5ce828af76094ee62aa` |
| Cleanup | `ecf850fea130ec407ccbee47139f74052abcdef95ea13bb42c1f9da63cccc707` |

See the [disposable procedure](../testing/upgrade-installed-helper.md#verify-first-authorization-in-a-disposable-guest).
The worker-enabled path, an authenticated production owner, installed
upgrade, service health, recovery and settlement still require separate
evidence.
