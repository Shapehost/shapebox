# INS-01 disposable first authorization on 30 December 2026

**An isolated Linux guest passed the cancellation, first authorization
and replay checks with the optional execution worker disabled.** The worker-enabled configuration still needs a safe
observation window. This test stopped before publishing an upgrade intent.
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
at `7b77ff492055adf6a7b74b5c036c3ba3aa158e9e` used the same database,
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
force. The passing guest specified `exec_reconciliation: false` in its
original plan. Automatic qualification, lifecycle and runtime reconciliation
remained enabled. No live service was stopped or reconfigured to create the
window. The trace stayed quiet across the separate 1,936 ms first-grant
check and the 6,869 ms authorization test.

## Verification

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
| Test executable | `042ea71b2a89009b8d812009b6b2ffac0648e367d4ec8023b71c8fabcf28b2ac` |
| Reviewed R2 control plane | `7c830bfe124566307936b9e2567ff8d22dd97013ef3185ae22dac223b2d4fc95` |
| R2 manifest | `b584882e3bc208b1e9ffb8085793665986b23414130ea91e009f48ce07931b5f` |
| Worker-enabled trace review | `ced3c8ea51f6e4208687dd9ffd97619839f1c8058c83d214d010a33ffeb9928d` |
| Worker-enabled cleanup | `8da12941b8e4bf7a78a7887e9cf7c37deff542b0ac97f630d1e298bb28e9f84f` |
| Passing result | `0a90c893a780afb2ff77baf07a38f6fd34a441bdb198a036b8dae8886a6b1c43` |
| Passing review | `f27f0de88466dfd0d02d2d7cea5fe9e6330238453ce0b7d0fd97a9322e1ae758` |
| Passing cleanup | `b15e18f9053382dbcb1451d8c5d6d000652c26f74b63e84335b0c075e196c04d` |

See the [disposable procedure](../testing/upgrade-installed-helper.md#verify-first-authorization-in-a-disposable-guest).
The worker-enabled path, an authenticated production owner, installed
upgrade, service health, recovery and settlement still require separate
evidence.
