# Local account recovery and password changes

Status: bounded local recovery and authenticated password change accepted; see the [validation report](reports/m1-local-account-recovery-2026-11-14.md) for source, PostgreSQL, CLI, browser and cleanup evidence. M1-02 remains open, including OIDC and broader account management.

## Authority and scope

Two explicit paths use the same transactional password-change boundary:

- A signed-in local user changes their own password through `POST /v1/account/password`, presenting the current and new passwords. The endpoint requires the current live session, exact dashboard Origin and CSRF validation.
- A trusted local operator runs `shapebox auth recover --config FILE --email EMAIL --password-stdin`. The command reads configuration and database credentials through protected files owned by the current effective user. It targets only an existing, enabled platform administrator. Possession of the correctly protected database configuration is privileged recovery authority; this is not an independently authenticated remote administrator endpoint.

Neither path creates accounts, reactivates disabled users, changes roles/project membership, rotates node credentials or grants access to another project. There is no public forgotten-password route. The recovery CLI does not apply migrations automatically: the intended schema must already contain the reviewed migration supplied by the normal deployment process.

Password hashing retains the existing bounded password/KDF policy. The existing user row is locked consistently with Login. Password replacement, revocation of **all** the user's sessions, and a non-secret audit event commit atomically. A failure before commit changes none of these. A success does not issue a replacement session. Concurrent login must not leave an old-password session valid after recovery commits.

Existing session-bound API and streaming authorization must observe revocation through their normal checks. This does not terminate guests or erase durable lifecycle work already authorized. Do not describe asynchronous active-stream closure as instantaneous.

## Local operator procedure

1. Identify the intended installation and its protected configuration/database-secret files. Confirm the enabled administrator email and existing schema version. Use the deployment's normal backup/recovery requirements; never point the command at another application's database.
2. Run the command below with the replacement password supplied privately through stdin. Do not put passwords in arguments, shell history, environment variables, repository files or logs. Do not pipe from a command that prints or logs the secret.

   ```text
   shapebox auth recover --config /ABSOLUTE/PRIVATE/control-plane.json --email administrator@example.test --password-stdin < /ABSOLUTE/PRIVATE/new-password
   ```

The redirected password file must already exist, be privately provisioned with mode 0600, and be removed using the operator's secret-handling procedure afterward. Interactive terminal input is refused to avoid echoed passwords.

3. On confirmed success, explicitly sign in through the ordinary HTTPS login using the new password. Previous sessions, including the operator's browser session if it belonged to that account, are revoked.
4. On a transport/database commit-acknowledgement failure, treat the outcome as uncertain. Attempt ordinary login with the chosen new password to determine whether recovery committed. Do not infer rollback from an error, automatically retry the mutation, create another account or modify the database manually.
5. Verify the expected administrator identity and unchanged project memberships. Retain only non-secret outcome/audit metadata in the operational record.

The signed-in browser flow follows the same outcome rule: confirmed success clears local session state and asks for a fresh login. An ambiguous response must explain uncertainty and offer explicit login rather than silently repeating a password mutation.

## Acceptance gates

- Disposable PostgreSQL tests prove password/audit/all-session changes are atomic; rollback and concurrent Login/recovery do not preserve old-password authority.
- Existing enabled-admin recovery succeeds; unknown/non-admin/disabled accounts fail without creation, reactivation, role or membership changes.
- Self-service requires the exact live session and correct current password; missing/foreign Origin, CSRF failure, revoked session and wrong current password cannot mutate credentials.
- Old-password login fails after success; new-password login succeeds; all earlier sessions fail subsequent authorization. Relevant active-stream checks must reject revoked authority without claiming every transport has identical latency.
- CLI tests verify protected file ownership/modes, bounded stdin, no automatic migrations and no passwords/tokens/database URLs in output or error text.
- Audit rows contain change ID, target user ID, method class and time only. `local_administrator` identifies the method, not a named OS operator; this is not general audit history. They never contain password material, hashes, session secrets, CSRF values or database credentials.
- Actual TLS browser verification covers successful change, explicit new login, stale-session refusal, mobile layout and console behavior. Operator CLI recovery is exercised against the same isolated installation, with final schema/config/credential cleanup evidence.
- Review the final source revision and affected checks before merge. No production recovery or remote application change is authorized by this development report.

## Follow-on product queue

1. M1-03 signed release archives/checksums and verification, then container/Compose packaging and documented upgrades/uninstall. Existing systemd installation evidence should be credited without claiming signed distribution already exists.
2. M1-02 OIDC with explicit issuer/subject linking policy, state/nonce/PKCE and local recovery boundaries. A disposable issuer is test evidence, not organizational-provider deployment.
3. M5 managed same-host local-only suspend/resume: atomic matching RAM/device/disks, original VMM exit, exclusive restore and memory-file lifetime. Cold restart and disk-only snapshots are not this feature.

Public preview deployment, independent-host/object-storage durability, broad checkpoint compatibility, Android and the remaining M0–M7 gates remain open.
