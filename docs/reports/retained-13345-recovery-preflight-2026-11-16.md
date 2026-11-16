# Retained 13345 recovery preflight — 16 November 2026

Read-only observations at approximately 02:16 UTC verified the intended lab VM UUID `7d884427-4524-4109-a73b-fc847229a72d` is running. SSH used strict host-key checking. No service start, configuration replacement, database migration, certificate recovery, retirement, disposal or reservation release was performed.

## Observed installation

The original node configuration and runtime trust hashes match their pins in the retained apply plan. The expected node remains `0b38d2d218d95f0aa2280c13c2e2f7a3`. Both `agents-cloud-node.service` and `agents-cloud-helper.service` are inactive/dead with MainPID 0. The state directory is `/var/lib/agents-cloud/service-agent`, UID/GID 61002, mode 0700; its identity and checkpoint/command/exec/file journals remain present. Presence does not establish journal validity or completion.

The node certificate expired at **2026-11-16 00:47:38 UTC**. Server TLS is valid until **2026-11-16 23:47:30 UTC** and the node issuer CA until 15 November 2027. Recheck validity at execution time. No private keys or certificate PEM contents were exported into this evidence.

See [configuration observation](evidence/retained-13345-preflight/configuration.txt) and [certificate observation](evidence/retained-13345-preflight/certificate-validity.txt). These are sanitized QGA command outputs, not a database snapshot or historical execution attestation.

## Required recovery ordering

1. Preserve the original schema, signer, trust pins, installation files, identity and journals in protected backups before starting a control plane that applies migrations.
2. Establish exact historical helper execution provenance; a matching binary hash alone is insufficient.
3. Recover the expired certificate through the supported explicit administrative recovery workflow. Do not enroll a replacement node or silently rotate it. The existing recovery transaction clears qualification and increments qualification epoch; it is not a qualification-preserving operation.
4. Deliver only explicitly bound retirement/disposal through a reviewed recovery-only command that does not heartbeat, requalify or dispatch ordinary lifecycle work. Keep ordinary workers stopped.
5. Require terminal typed receipts and exact accounting before any cleanup or capacity-release claim.
6. Before a same-RAM retry, implement and review explicit upgrade compatibility authority. Ordinary binary replacement cannot preserve original generation: helper executable hash, cgroup identity and preflight configuration are generation inputs. Never rewrite historical manifest/generation fields to make a new helper appear old.

The separate recovery-only delivery and compatibility design are in progress. Installed recovery, warm retry and full cleanup remain unverified. Existing failed-run evidence and resource holds remain authoritative.
