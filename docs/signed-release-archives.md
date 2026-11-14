# Signed release archives and trust bootstrap

Status: bounded signed-archive/bootstrap and fresh service installation accepted; see the [validation report](reports/m1-signed-release-archives-2026-11-14.md). This is not Ready/KVM runtime qualification. Container/Compose delivery, control-plane deployment, upgrades, rollback and uninstall remain separate required work.

## Trust boundary

A release signature authenticates bytes to an independently trusted Ed25519 public key. It does not establish that the signer is trustworthy, that the source was reviewed, that a release is current, or that its binaries are safe to execute. An unsigned checksum authenticates nothing by itself.

Operators obtain the publisher public key through a separate authenticated channel and pin it as an explicit PEM input. A key downloaded beside the archive cannot bootstrap its own trust. The manifest key ID identifies the selected key; it is not a trust decision. The initial qualification uses a disposable test signing key only. Production key provisioning, custody, rotation/revocation and distribution are not delivered by this slice.

Do not run an unverified downloaded `vmctl` to decide whether that same download is authentic. The release provides a standalone verifier companion that must first be authenticated using the independently trusted public key and an already trusted local OpenSSL executable. The independently verified manifest binds the exact `bin/vmctl` checksum/size and applicable target/version; the standalone companion must match that authenticated entry. Only after successful independent signature and checksum verification may the downloaded verifier execute. There is no separate trust-bearing companion manifest: authenticate the release manifest before parsing its `bin/vmctl` entry, then verify the companion size/hash. Never replace this step with executing a bundled self-check.

## Manifest and archive contract

The manifest is strict canonical JSON followed by one LF. The detached signature is exactly 64 raw Ed25519 bytes over the concatenation of `agents-cloud/release-manifest/v1`, one NUL byte, and those exact manifest bytes. The NUL is part of the signing domain; it must not be omitted or replaced with printable `\\x00`. The independently supplied PEM key must match the signed key identifier.

The manifest binds format/product, explicit release version, source commit, pinned Go toolchain, target OS/architecture, archive basename/size/SHA-256 and sorted exact file paths/sizes/hashes/modes. The initial target is Linux amd64 with Go 1.27.3. The verifier requires an explicit expected version and target. A valid older signed artifact remains valid if the operator explicitly selects it: there is no freshness, automatic update or anti-rollback guarantee.

The format bounds are 64 KiB manifest, 256 MiB archive, 128 MiB per file, 512 MiB aggregate file bytes and at most 64 entries. Only the approved regular-file layout and modes are accepted. Noncanonical manifests, unknown/duplicate fields, unsupported versions, path traversal, links, special files, duplicate/unlisted entries and mismatched sizes/hashes must fail closed.

Verification authenticates the manifest and archive before publishing extracted files. Extraction keeps ownership of its private staging directory, uses no-overwrite destination publication, and verifies each expected file. It must not execute binaries, install services, create accounts, alter existing configuration or remove a pre-existing destination. Cancellation and error cleanup remove only resources owned by that invocation.

## Producer outputs

For a selected version, the fixed output basenames are `agents-cloud-<vSemVer>-linux-amd64.tar.gz`, the same base plus `.manifest.json`, `.manifest.sig`, and `.vmctl`. The `.manifest.sig` is raw 64-byte signature data; `.vmctl` is byte-identical to archive entry `bin/vmctl`. The key ID is SHA-256 of the Ed25519 public key's PKIX DER representation.

The producer accepts `--repository`, `--output`, `--version`, `--signing-key-file` and optional `--go`. It requires a new private output directory outside the checkout and clean tracked/untracked Git state before and after building. Four Linux amd64 binaries use CGO disabled, trimpath, disabled VCS embedding and an empty build ID. These inputs describe intended deterministic construction; repeated-build equality was observed for the exact final lab inputs; broader reproducibility is not claimed.

## Operator sequence

1. Select the intended release and target explicitly. Obtain and protect the independently authenticated public key. Keep signing private keys outside the source tree and release output; use protected file/descriptor input, not arguments containing secrets, environment variables or logs.
2. Use trusted OpenSSL to verify the raw release signature over the exact domain-prefix/NUL/manifest bytes. Only then parse the authenticated manifest, locate `bin/vmctl`, and compare both its size and SHA-256 with the downloaded `.vmctl` companion. Stop on any mismatch, unsupported algorithm or ambiguous verification result.
3. Run the authenticated verifier with the selected public key, expected version/target, manifest, raw signature and archive. Do not automatically fetch or trust a replacement key.
4. Extract only into a new destination. Keep the signed manifest and verification receipt as non-secret provenance. Check explicit failures rather than assuming an existing directory is a successful replay.
5. Use the existing fresh-only installation procedure with the verified extracted artifacts and separately provisioned protected configuration/ticket inputs. Existing installation/replay checks remain authoritative. Extraction is not installation; service health is not enrollment, runtime qualification or Ready proof.

This slice does not authorize in-place upgrade, automatic downgrade, adoption of foreign units/directories, signing-key rotation, or uninstalling an existing deployment. These need explicit reviewed procedures and acceptance.

## Required acceptance

- Repeated builds from the same clean source, pinned dependencies/toolchain and selected release inputs produce matching unsigned archive/manifest bytes; distinguish measured reproducibility from intended determinism.
- Verify raw signature interoperability with trusted OpenSSL, including the exact NUL domain and final LF. Independently authenticate the verifier companion before executing it.
- Reject wrong keys, changed signature/manifest/archive, wrong version/target, unknown format and missing files without publishing a destination.
- Exercise archive path/type/duplicate/size/expansion attacks, truncation, cancellation, destination collision and source-file replacement. Prove no writes outside owned staging and no deletion of unrelated data.
- Confirm secrets are absent from manifests, checksums, build logs, receipts and archives. Tests use disposable keys; publishing those tests is not production trust provisioning.
- Run safe commands from extracted Linux binaries and qualify a fresh isolated service installation with explicit artifact provenance, normal cleanup and preservation of existing applications.
- Review the exact final source and evidence before release/merge. No qualification is inferred solely from source compilation.

## Full M1-03 and project queue

Signed archives are the first packaging increment. Container images and verification, development Compose, control-plane deployment, upgrade/rollback/uninstall boundaries and production trust distribution remain open. Existing embedded dashboard and systemd installer functionality should be credited separately rather than relabelled as signed packaging.

M1-02 OIDC/general account management and M5 managed suspend/resume remain substantive next capabilities. Public preview deployment, independent-host/storage durability, Android and broader M0–M7 qualification remain open.

## Independent verifier bootstrap helper

Use `scripts/release/verify-bootstrap.py` only from independently reviewed/trusted source, not an unsigned downloaded helper. Select a trusted local OpenSSL supporting Ed25519 `pkeyutl -rawin` (the Mac system LibreSSL is not qualification evidence). For example, with all release inputs in an operator-owned protected directory:

```text
python3 /TRUSTED/CHECKOUT/scripts/release/verify-bootstrap.py --openssl /usr/bin/openssl --trusted-key /PROTECTED/publisher.pem --manifest /PROTECTED/agents-cloud-v1.2.3-linux-amd64.manifest.json --signature /PROTECTED/agents-cloud-v1.2.3-linux-amd64.manifest.sig --companion /PROTECTED/agents-cloud-v1.2.3-linux-amd64.vmctl --version v1.2.3
```

The helper never executes the companion. It checks Ed25519 PKIX DER/key ID, authenticates the exact domain-prefixed manifest with OpenSSL before parsing, and checks the signed product/version/target and `bin/vmctl` size/hash. Its limited parser is not a replacement for the full archive verifier. Local unit checks mock the OpenSSL invocation; actual OpenSSL interoperability subsequently passed in the recorded lab qualification.

Every input path must be absolute and canonical, with no symlink components. All parent directories must be root/current-user owned and not group/world writable; files must be singly linked regular no-follow inputs with the same ownership/write restrictions. Thus `/tmp` and `/private/tmp` are not acceptable protected input/extraction parents. The signing builder also rejects ignored files and assume-unchanged/skip-worktree index entries; use a clean isolated checkout and explicit Go 1.27.3 executable with local toolchain selection.

Verification does not defend against a malicious concurrent process with the same effective user or root replacing files after verification. Keep the companion and trusted key in the protected directory until execution, and do not treat the emitted path as an immutable file descriptor or a guarantee about a later reread.

After independently authenticating the companion, the current CLI flags are:

```text
/PROTECTED/agents-cloud-v1.2.3-linux-amd64.vmctl release verify --manifest /PROTECTED/agents-cloud-v1.2.3-linux-amd64.manifest.json --signature /PROTECTED/agents-cloud-v1.2.3-linux-amd64.manifest.sig --archive /PROTECTED/agents-cloud-v1.2.3-linux-amd64.tar.gz --trusted-key /PROTECTED/publisher.pem --version v1.2.3 --os linux --arch amd64
/PROTECTED/agents-cloud-v1.2.3-linux-amd64.vmctl release extract --manifest /PROTECTED/agents-cloud-v1.2.3-linux-amd64.manifest.json --signature /PROTECTED/agents-cloud-v1.2.3-linux-amd64.manifest.sig --archive /PROTECTED/agents-cloud-v1.2.3-linux-amd64.tar.gz --trusted-key /PROTECTED/publisher.pem --version v1.2.3 --os linux --arch amd64 --destination /PROTECTED/new-release
```

These are intended command forms, not recorded installation results. The destination must not exist. Container/Compose packaging is the next substantive queue before OIDC and managed suspend/resume.
