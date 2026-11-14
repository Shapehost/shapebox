# M1 local account recovery validation — 2026-11-14

Status: source/database checks and browser/operator recovery acceptance passed; final Linux CLI integration and outer infrastructure cleanup remain pending. Source checkpoint `589fb343320131dfd7ed5e84ea12113d03aa5101` includes the corrected cross-authority fixture. The successful browser/operator run below uses the corrected fixture; final source and outer cleanup evidence are still awaited.

The implementation provides protected local recovery for an existing enabled administrator and authenticated self-service password change. Both atomically replace the password, revoke all sessions and write a non-secret audit receipt. No account, membership, role or node credential is created or changed. The CLI verifies the migration ledger without applying migrations. Browser success requires explicit new login; ambiguous responses do not trigger automatic retries. See the [contract and operator procedure](../local-account-recovery.md).

## Source and database evidence

| Check | Observed result |
| --- | --- |
| Disposable PostgreSQL `TestPassword*` on Mac | Passed, 10.118s; invalid authority, eligibility/rollback, competing changes and concurrent Login |
| PostgreSQL migration read-only verification | Five cases passed, 2.562s |
| PostgreSQL HTTP password authority/revocation | Passed, 2.774s |
| Native CLI LocalRecovery race | Passed, 1.378s; vet and vmctl build passed |
| UI focused tests | Seven passed |
| Linux full auth integration race | Passed, 33.436s |
| Linux full migrations integration race | Passed, 33.349s |
| Linux HTTP password/guard checks | Passed, 2.334s |
| Linux CLI recovery tests | Passed, 1.026s; vet passed |
| Linux cross-authority checks | Both cases passed, 3.957s |

The first native cross-authority fixture failed in 1.569s because it tried to create a duplicate active certificate. The test fixture was corrected to reuse the existing certificate (`589fb3`); actual PostgreSQL validation then passed in 3.789s. This was a fixture correction, not a weakening of product authority.

The pre-DSN-fix Linux delivery verified 945 source entries. Its inventory is a historical source checkpoint, not proof of a later corrected fixture or browser outcome.

## Browser attempt ledger

1. The first fixture omitted enrollment/machine stores. Administrator loading of `/v1/nodes` returned 404. The run failed; schema and credential cleanup passed. Correction `30eccee` supplies real stores and adds a TLS nodes preflight.
2. The second attempt observed successful self-service change: old-password and second-session denial, new-password login, preservation of another user's access, and mobile behavior. Both local CLI recovery attempts were refused. Audit counts remained one self-service change and zero local recovery changes; the read-only migration ledger remained at version 32. The executor deliberately submitted a failed receipt, and cleanup passed.

The suspected second-attempt issue is fixture serialization of the original DSN without its modified `search_path`, causing read-only verification against the wrong schema. Correction `8d18af` serializes the modified DSN and verifies migrations through a freshly reopened connection before handing the configuration to the CLI. No database validation guard was bypassed.

## Successful browser/operator attempt 3

The corrected fixture passed all ten checks in 138.88s (139.159s package duration). The [sanitized result](evidence/m1-local-account-recovery/browser-attempt3-result.json) records password change, all-session sign-out, old/intermediate-password refusal, new-password login, local administrator recovery and recovered-password login, preserved other-user access, mobile behavior and console checks. Audit counts were exactly one self-service and one local-administrator change. Memberships were preserved. The fixture schema and credentials were removed and the browser closed.

The executed native CLI SHA-256 was `919719b58d6e6cf67b6ca4efc64ec28fc85ec6615013a6c910a174ffc5b9746e`. The delivered inventory verified 945 files with manifest SHA-256 `ea196812bbad1a4803953c2cc4b941f1c72473471bb0a6532f39103e6c9f1ea9`. Parent containers, services and firewall matched their before-run values. This does not yet claim final removal of the newly owned local PostgreSQL container and outer private configuration, which remain for the additional Linux CLI integration test.

Safe logs are archived as [Linux tests](evidence/m1-local-account-recovery/linux-tests.txt) and [cross-authority tests](evidence/m1-local-account-recovery/authority-linux-tests.txt). No private handoff or browser CLI log is included.

## Remaining acceptance

- Complete the additional Linux CLI integration test and pin the final source revision.
- Retain the successful browser/operator receipt alongside final source verification and outer cleanup evidence.
- Preserve exact session and cross-authority revocation checks, unchanged memberships/other-user access, mobile layout and classified browser console evidence.
- Record final cleanup of fixture schemas, protected credentials and the newly owned bounded PostgreSQL container; compare the eight pre-existing containers with baseline. The owned container uses 512 MiB memory, one CPU and 256 MiB tmpfs; final cleanup has not yet been reported.
- Review the final source/evidence revision before merge. OIDC, signed release packaging, managed suspend/resume and the full M0–M7 scope remain open.

Linux logs are staged at `/tmp/account-recovery-linux-tests.txt` and `/tmp/account-recovery-authority-linux.txt`; safe durable evidence archival remains part of finalization. Private fixture inputs must not be archived or printed.
