# Fresh runtime service installation

New enrollment tickets reserve a node ID before any node or certificate exists. The administrator API returns `reserved_node_id` with the ordinary ticket receipt. Idempotent ticket replay returns the same reservation but never returns the secret again. The reservation is an identifier, not authority: only valid ticket redemption with a CSR creates the node and certificate.

For a fresh runtime-enabled installation:

1. Issue a new enrollment ticket through the authenticated administrator API. Store its secret in the existing protected ticket file. Record the non-secret `reserved_node_id`.
2. Put that value in the node configuration as `expected_node_id`. Configure the intended runtime/qualification modes and helper socket through the normal protected node configuration.
3. Prepare a root0600 runtime trust document with `node_id` equal to the same reservation and `public_key` equal to the deployment's execution-signing public key, using canonical unpadded base64url. Obtain this key from protected administrator provisioning: `shapebox execution-key-public --key-file KEY` (or the output of `shapebox execution-key-init`) prints it on the control-plane side. The ticket response does not supply or authorize a new signing key.
4. Supply the trust file, explicit fleet capacity and qualification reserve through service-install `runtime`, alongside the [explicit memory policy](node-memory-policy.md). For automatic qualification, set `qualification_reserve` to exactly the smoke profile's vCPU count, memory plus overhead, and disk plus snapshot allowance. When the smoke profile omits `runtime_profile`, use 1 vCPU, 768 MiB memory and 768 MiB disk. The restricted smoke profile's UID and GID must lie outside their respective 1024-ID fleet ranges. Both `service-plan` and the helper check that fleet and reserve vCPUs together fit the visible CPU count. Omit the reserve for manual qualification. Runtime plus qualification memory must fit the declared runtime budget.
5. Run the existing preflight, `shapebox node service-plan`, review the plan, and `shapebox node service-apply` procedure. The installer pins and validates the trust and node inputs, installs helper configuration once, then starts the services. Enrollment must return a valid certificate for the expected ID before the node persists the assigned identity.
6. Reapply the exact completed plan to verify the owned configuration and effective process limits. Replay does not replace generated configuration or reenroll the node.

The installer rejects a missing or mismatched expected node ID for an explicit runtime configuration. The node rejects a validly signed enrollment response for another ID, and rejects reopening an installed identity under a different expected ID. Existing legacy configurations without an expected ID retain their behavior. Legacy tickets migrated with a null reservation remain redeemable through their original path, but cannot supply a preassigned identity for this fresh runtime procedure; issue a new ticket instead of guessing an ID.

Migration 0027 preserves existing pending and consumed tickets and the previous migration checksum. It adds a separate nullable, unique reservation column; it does not repurpose the consumed node foreign key or insert placeholder nodes. Concurrent issuance/redeeming retains the existing transactional and same-CSR replay contracts. Expired or revoked enrollment cannot be revived by knowing the reserved ID. An identity collision fails closed without consuming the ticket or silently selecting another identity.

This procedure is fresh-install-only. It does not adopt state from another node, import a private node identity, mutate an existing installation, or supply an upgrade/rollback protocol. A failed or interrupted apply still retains its owned intent for explicit recovery. Runtime qualification and artifact approval remain required before scheduling. The node memory limit is independent of host/helper accounting and does not enable compressed-v2 publication or establish off-host recovery.

The lab acceptance mode is `scripts/lab/service_split_smoke.py --runtime-install-policy --linux-product-candidate <pinned-candidate-directory>`, using the exact lab-built binaries. It is restricted to the existing isolated VM and cannot be combined with the historical configuration-mutating fault fixtures. It binds trust before apply, runs the preinstalled candidate path, and compares generated configuration hashes and completed replay afterward.

## Optional publication credentials

For a fresh publication-enabled node, supply service-install `publication.backend_file` with an absolute protected backend JSON path. The node input must enable `publication_reconciliation` and reference that same backend source. Explicit runtime configuration and matching expected node identity are required. The backend contains the validated destination and an absolute `credentials_file` reference to a separate protected JSON file.

To report the access key ID digest, set `"report_access_key_id_sha256": true`
alongside `"role": "publisher"` or `"role": "collector"` in the protected
backend JSON before planning. First apply [migration 0103](../migrations/0103_publication_access_key_id.sql)
and upgrade the control plane, installer, recovery tools and node agent.
Older strict readers reject the new field even when set to false. Omit
it to keep the previous configuration and request format.

On each opted-in paged `collection-next` request, the agent sends
`access_key_id_sha256` as 64 lowercase hexadecimal characters alongside
`credential_role`. If it cannot read the protected credentials or the backend
settings have changed, it skips the poll. Administrators can inspect
`reported_access_key_id_sha256` with `shapebox user publication-holder list`.
The digest identifies the last reported key ID for `reported_backend`.
A later report without a digest clears it. Matching IDs do not establish
provider access or prove that a secret was rotated.

Planning binds destination metadata and the credential source path without reading secret contents. Fresh apply validates the credentials, installs root0600 copies, and generates the backend and node configuration before starting services. The node receives exactly `publication-backend.json` and `publication-credentials.json` through its fixed systemd credential namespace. The reader requires protected root-owned ancestors and immutable files on a read-only mount; ordinary protected configuration reads remain unchanged.

Completed replay requires the owned files and unchanged generated backend. Secret contents and hashes are excluded from plans and receipts. Credential replay checks file identity and protections, so it does not detect a root administrator rewriting the same inode in place. This is not a credential rotation or upgrade procedure. Destination identity remains readable independently of credentials for cleanup of durable publication results.

The local lab fixture can combine fresh runtime installation with `--paired-snapshots --snapshot-initrd <pinned-initrd> --snapshot-publication`. It prepares private inputs before apply and checks installed configuration and credential file identity after publication. Local storage evidence does not establish off-host durability.
