# Pinned HTTPS trust for a managed publisher

**Source implementation, 13 December 2026.** The [managed installer](../../internal/serviceinstall/publication_config.go) can bind a private CA bundle to a publication plan. The [LW9 qualification](../runbooks/object-store-provider-acceptance.md) still needs an independently reviewed release, a live provider and installed evidence. The [earlier observation review](../reports/lw9-service-review-2026-12-13.md) records the original staging gap.

## Operator inputs and compatibility

Set `ca_file` in the operator's protected HTTPS backend file. Supply one to sixteen PEM CA certificates, at most 16,384 bytes total including whitespace. Use a distinct, absolute, root-owned private source file under protected directories, outside the installed configuration and systemd credential trees. Exclude private keys, leaf certificates, comments and PEM headers. Compare the SHA-256 of these exact public bytes with the independently approved CA digest before accepting the plan. The installer cannot establish who controls a CA.

Plans without a CA retain their previous serialization and unit contents. A new plan with a CA requires compatible installer, replay, teardown and node binaries. Older strict readers can refuse new fields. The new managed reader rejects a systemd publication credential paired with an external operator CA path. Standalone file-based clients continue to use their protected CA paths. The digest of the destination still covers the destination fields alone.

## Verification chain

1. Planning checks the bundle and seals its path and SHA-256 in `publication.ca`. It does not need publisher access keys. Fresh apply checks the input protection and digest again before staging the verified bytes as root at `/etc/shapebox-services/publication-ca.pem` with mode 0600.
2. The [node unit](../../internal/serviceinstall/units.go) requests `publication-ca.pem` through systemd. The generated backend sets `ca_file` to `/run/credentials/shapebox-node.service/publication-ca.pem` and `managed_ca_sha256` to the plan pin. Keep that generated digest out of operator inputs.
3. The [node reader](../../internal/publicationconfig/config.go) requires the fixed backend, publisher credentials and CA in the same service namespace. A dedicated [CA reader](../../internal/servicecredentials/read_linux.go) checks the read-only credential mount. The client checks the digest before constructing the store. A missing, changed or unreadable CA fails the load. The [S3 transport](../../internal/snapshotstore/s3.go) uses the supplied trust roots exclusively. Historical identity lookup still needs no CA or provider credentials.
4. [Replay](../../internal/serviceinstall/replay.go) and [teardown](../../internal/serviceinstall/teardown_view.go) expect the exact CA digest and file mode. Publisher access keys remain excluded from receipt hashes. A changed CA requires a newly reviewed plan. This change provides no in-place rotation procedure.

## Remaining proof

The [portable tests](../../internal/serviceinstall/publication_ca_test.go) cover certificate bounds, plan round trips, namespace rewriting, compatibility, replay and teardown. The [Linux fixture](../../internal/serviceinstall/publication_config_linux_test.go) exercises protected inputs, changed certificates, permission drift and symlink refusal. Run it in an isolated Linux test environment with the required privileges.

For installed acceptance, capture the pinned plan, protected unit and credential metadata, CA digest and destination identity independently. Prove a matching HTTPS connection and refusal of a server trusted only by the system pool. Verify replay and teardown on the same candidate. Retain the publication role and provider checks in the LW9 runbook. Never publish access keys or credential contents.
