# Signed release archives and trust bootstrap

Status: bounded signed-archive/bootstrap and fresh service installation accepted; see the [validation report](reports/m1-signed-release-archives-2026-11-14.md). This is not Ready/KVM runtime qualification. Container/Compose delivery, control-plane deployment, upgrades, rollback and uninstall remain separate required work.

## Trust boundary

A release signature authenticates bytes to an independently trusted Ed25519 public key. It does not establish that the signer is trustworthy, that the source was reviewed, that a release is current, or that its binaries are safe to execute. An unsigned checksum authenticates nothing by itself.

**The signing key used so far is a disposable test key.** No artifact signed with it is a production release. Production key custody, rotation/revocation and public-key distribution remain open owner decisions (tracker D-03/D-04); this document and the SBOM/notices below do not change that.

Operators obtain the publisher public key through a separate authenticated channel and pin it as an explicit PEM input. A key downloaded beside the archive cannot bootstrap its own trust. The manifest key ID identifies the selected key; it is not a trust decision. The initial qualification uses a disposable test signing key only. Production key provisioning, custody, rotation/revocation and distribution are not delivered by this slice.

Do not run an unverified downloaded `vmctl` to decide whether that same download is authentic. The release provides a standalone verifier companion that must first be authenticated using the independently trusted public key and an already trusted local OpenSSL executable. The independently verified manifest binds the exact `bin/vmctl` checksum/size and applicable target/version; the standalone companion must match that authenticated entry. Only after successful independent signature and checksum verification may the downloaded verifier execute. There is no separate trust-bearing companion manifest: authenticate the release manifest before parsing its `bin/vmctl` entry, then verify the companion size/hash. Never replace this step with executing a bundled self-check.

## Manifest and archive contract

The manifest is strict canonical JSON followed by one LF. The detached signature is exactly 64 raw Ed25519 bytes over the concatenation of `agents-cloud/release-manifest/v1`, one NUL byte, and those exact manifest bytes. The NUL is part of the signing domain; it must not be omitted or replaced with printable `\\x00`. The independently supplied PEM key must match the signed key identifier.

The manifest binds format/product, explicit release version, source commit, pinned Go toolchain, target OS/architecture, archive basename/size/SHA-256 and sorted exact file paths/sizes/hashes/modes. The initial target is Linux amd64 with Go 1.27.3. The verifier requires an explicit expected version and target. A valid older signed artifact remains valid if the operator explicitly selects it: there is no freshness, automatic update or anti-rollback guarantee.

The format bounds are 64 KiB manifest, 256 MiB archive, 128 MiB per file, 512 MiB aggregate file bytes and at most 64 entries. Only the approved regular-file layout and modes are accepted. Noncanonical manifests, unknown/duplicate fields, unsupported versions, path traversal, links, special files, duplicate/unlisted entries and mismatched sizes/hashes must fail closed.

Verification authenticates the manifest and archive before publishing extracted files. Extraction keeps ownership of its private staging directory, uses no-overwrite destination publication, and verifies each expected file. It must not execute binaries, install services, create accounts, alter existing configuration or remove a pre-existing destination. Cancellation and error cleanup remove only resources owned by that invocation.

Extraction faults (REL-10). A failed filesystem step is reported as a typed `release.ExtractError` naming the step (`stage`, `mkdir`, `create`, `write`, `chmod`, `sync`, `dirsync`, `stagesync`, `rename`, `parentsync`) and wrapping the errno, so a full filesystem shows as `ENOSPC`. Every failure before publication, including a refused write, a failed file or directory fsync and a failed rename, removes the private staging directory and leaves nothing at the destination, so the same command can be retried. If the parent-directory fsync fails after the rename, the tree is moved back under its staging name and removed, so that case is retryable too. Only if that move back also fails does the complete, verified tree stay at the destination, and the error then says so (`Published`). Size bounds are checked on the signed manifest before anything is staged. A process killed mid-extract can leave only a `.release-<random>` staging directory beside the destination, never a partial destination. A later extraction does not remove it, because it does not own it. Remove it by hand once no extraction is running. Tests inject a fault at every step and also make the kernel refuse a write with `RLIMIT_FSIZE` (`internal/release/extract_fault_test.go`, `extract_fsize_linux_test.go`).

## Producer outputs

For a selected version, the fixed output basenames are `agents-cloud-<vSemVer>-linux-amd64.tar.gz`, the same base plus `.manifest.json`, `.manifest.sig`, and `.vmctl`. The `.manifest.sig` is raw 64-byte signature data; `.vmctl` is byte-identical to archive entry `bin/vmctl`. The key ID is SHA-256 of the Ed25519 public key's PKIX DER representation.

Each archive also contains `THIRD_PARTY_NOTICES`, one `sbom/<binary>.spdx.json` per shipped binary (see [SBOMs and third-party notices](#sboms-and-third-party-notices)), and the reviewed packaging files `share/systemd/agents-cloud-control-plane.service` and `share/sysusers.d/agents-cloud-control-plane.conf` (mode 0644, copied verbatim from the clean source tree; the build refuses a missing, empty, oversized or linked source). They are ordinary archive entries, so their sizes and SHA-256 digests are listed in the signed manifest `files` array and the signature covers them. No manifest field was added for them, so manifests signed before this change (four `bin/*` entries only) still parse and verify exactly as before.

Mandatory SBOMs (REL-11, verifier part). Manifest `format` 2 makes the SBOMs mandatory, and the signature covers the format number. The verifier accepts a format-2 manifest only if every `bin/<name>` entry has exactly one `sbom/<name>.spdx.json` entry (mode 0644, 1 byte to 4 MiB), there is no other `sbom/` entry, and no binary is nested. It then checks each SBOM's bytes against their signed digest. Each SBOM must be an SPDX 2.3 document with exactly one `DESCRIBES` relationship from `SPDXRef-DOCUMENT`. The described package must be named `bin/<name>`, carry the manifest version, and have exactly one `SHA256` checksum equal to the signed digest of that binary. No other package may claim a `bin/` name. A format-2 release that fails any of these checks does not verify, and extraction publishes nothing. Format 1 is unchanged, in the same way that #684 left releases without `compat.json` unchanged: its SBOM entries are ordinary files that nothing requires or interprets, and its receipt is byte-identical. The producer keeps format 1 by default. `release-build --manifest-format 2` signs the same archive bytes under a format-2 manifest. `THIRD_PARTY_NOTICES` is not required by either format. The pinned bootstrap helper `scripts/release/verify-bootstrap.py` still accepts only format 1, so a format-2 release cannot follow the operator sequence below until that helper and its lab pins are updated. That is why the producer default stays 1.

The producer accepts `--repository`, `--output`, `--version`, `--signing-key-file` and optional `--go` and `--compat` (see [Release compatibility record](#release-compatibility-record)). It requires a new private output directory outside the checkout and clean tracked/untracked Git state before and after building. Five Linux amd64 binaries (`control-plane`, `control-plane-recovery`, `guest-agent`, `node-agent`, `vmctl`) use CGO disabled, trimpath, disabled VCS embedding and an empty build ID. These inputs describe intended deterministic construction; repeated-build equality was observed for the exact final lab inputs; broader reproducibility is not claimed.

## Release compatibility record

Slice U1 of the [node service upgrade design](design/node-service-upgrade.md) (§3.2, INS-01) adds an optional `share/agents-cloud/compat.json`. It is an ordinary signed-manifest entry (mode 0644), so it is signed by the same release key and domain as every other file and the manifest format does not change. No new key, signing domain or trust input is introduced; release-key custody stays the open D-04 / REL-02 decision (design Q7).

- **Producer.** `release-build --compat <path>` names a tracked, repository-relative declaration. It holds every record field except `source_commit`, which the build fills from the clean revision it builds. The build refuses a missing, unknown, case-variant or duplicate key, a null, trailing data, a `release` other than `--version`, any out-of-bounds value, and a path that is absolute, unclean, outside the checkout or linked. It writes the one canonical encoding: compact JSON in field order, followed by one LF. Without `--compat` no record ships, and the archive is byte-identical to one built before U1.
- **Record (version 1).** `version` (1), `release` and `source_commit` (both must equal the manifest), `cp_min_schema_version` (1–9999, the newest migration number the release needs), `node_rollback_floor` (a release version no newer than `release`), `helper_start_writes_state` (no default), `preflight_digest_version` (1 or 2), `snapshot_format` (`[a-z0-9][a-z0-9._-]{0,63}`) and `transition_from` (sorted, unique SHA-256 hex values, at most 64, never null). The record is at most 8 KiB.
- **Verifier.** `vmctl release verify|extract` checks the record with the strict reader when the manifest lists it. A record that is not byte-equal to its canonical encoding fails verification, and extraction then publishes nothing. The receipt gains a `compat` object (`sha256` of the signed bytes and the decoded `record`) only when the release carries one. A release without the record still verifies, with an unchanged receipt. Per the design, such a release can be an upgrade source but never an upgrade target.
- **Not yet.** Nothing consumes the record. Enforcing the rollback floor and the CP schema minimum belongs to `upgrade-plan` and `upgrade-apply` (U3). The `helper_start_writes_state` release test needs a real helper on a drained workspace (U3 container). The values are the release author's declarations: the build checks their form, not whether they are true.

## SBOMs and third-party notices

Format choice: SPDX 2.3 JSON (ISO/IEC 5962). It records per-file SHA-256 hashes for the vendored browser files, is widely consumed, and can be emitted with the standard library alone; no third-party Go dependency was added.

`release-build` reads the module build info embedded in each freshly built binary (`debug/buildinfo`: main module, Go version, every linked module's path, version and `h1:` sum) and writes `sbom/<binary>.spdx.json`. Each document describes the binary (SHA-256, size, source commit), the Go standard library, every linked Go module, and, only for binaries that actually link `internal/httpapi` (currently `control-plane`), the vendored xterm.js, xterm addon-fit, noVNC and its bundled pako. The vendored entries come from `internal/httpapi/vendor/manifest.json` and `novnc/provenance.json`; the build refuses if any vendored file's SHA-256 differs from its provenance record, if a file is present but unlisted, or if a recorded local patch does not match the shipped hash. For Go modules the build recomputes the module-cache directory hash and refuses if it does not equal the `h1:` sum embedded in the binary, so license text is only taken from the exact linked source. Local `replace` directives are refused.

Determinism: documents are rendered from sorted inputs with fixed field order. The SPDX `created` field is the fixed epoch `1970-01-01T00:00:00Z` (like the tar mtime), not the build time, and `documentNamespace` is a non-resolvable `https://spdx.invalid/...` URI containing the binary digest. Repeated builds of the same clean source with the same module cache produced byte-identical archives, manifests and signatures in a local two-build run with a disposable key (the M7-05 worker run); this is measured for that run, not a general reproducibility claim.

`THIRD_PARTY_NOTICES` lists every component, which binaries use it, its heuristically recognized SPDX license identifier, and the verbatim license/NOTICE files (identical texts are printed once with the components they cover). Sources: module-cache license files, the Go toolchain `LICENSE` from `GOROOT`, and the vendored libraries' license files. The identifiers come from a text-fingerprint recognizer (Apache-2.0, MPL-2.0, MIT, ISC, BSD-2/3-Clause, Unlicense); they are not legal conclusions and SBOM `licenseConcluded`/`licenseDeclared` stay `NOASSERTION`.

**Fail closed:** the build refuses (and publishes nothing) if any linked module, the Go toolchain or any vendored library has no recognizable root license file, if module-cache content does not match its recorded hash, or if build info cannot be read. The command prints the non-secret reason, for example `github.com/x/y v1.0.0 has no recognizable license file`. An unrecognized license text must be reviewed by a person and the recognizer extended deliberately; there is no override flag.

Known limits:

- The agents-cloud project has no license file in the repository (D-03 lists the license decision as open), so its own license is `NOASSERTION`, and the notices say so.
- noVNC's `LICENSE.txt` mixes MPL-2.0 (core JS, which is what is embedded) with other licenses for assets that are not shipped; it is carried verbatim. MPL-2.0 source availability for the (locally patched) `core/rfb.js` is met only by publishing the source commit named in the manifest; **where that source is published is not decided** (owner decision with the repository/release hosting choice). No source archive is produced by `release-build` yet.
- SBOMs describe what the binaries link, not the guest images, Compose images, PostgreSQL, Firecracker or kernel artifacts; those are out of scope here.
- SBOMs and notices are unsigned beyond the manifest: they are authenticated only as archive entries after verification, and there is no standalone detached SBOM signature or attestation format (REL-02/REL-11 remainder). Format 2 binds each SBOM to its binary, but it does not check that the listed components are complete or true.
- Vulnerability reporting ([SECURITY.md](../SECURITY.md)) and the [supported-versions policy](supported-versions.md) are drafts with owner-decision placeholders.

## Operator sequence

1. Select the intended release and target explicitly. Obtain and protect the independently authenticated public key. Keep signing private keys outside the source tree and release output; use protected file/descriptor input, not arguments containing secrets, environment variables or logs.
2. Use trusted OpenSSL to verify the raw release signature over the exact domain-prefix/NUL/manifest bytes. Only then parse the authenticated manifest, locate `bin/vmctl`, and compare both its size and SHA-256 with the downloaded `.vmctl` companion. Stop on any mismatch, unsupported algorithm or ambiguous verification result.
3. Run the authenticated verifier with the selected public key, expected version/target, manifest, raw signature and archive. Do not automatically fetch or trust a replacement key.
4. Extract only into a new destination. Keep the signed manifest and verification receipt as non-secret provenance. Check explicit failures rather than assuming an existing directory is a successful replay.
5. After extraction, review `THIRD_PARTY_NOTICES` and the `sbom/*.spdx.json` files against your own license and vulnerability-scanning policy; they were authenticated as signed-manifest entries together with the binaries.
6. Use the existing fresh-only installation procedure with the verified extracted artifacts and separately provisioned protected configuration/ticket inputs. Existing installation/replay checks remain authoritative. Extraction is not installation; service health is not enrollment, runtime qualification or Ready proof.

This slice does not authorize in-place upgrade, automatic downgrade, adoption of foreign units/directories, signing-key rotation, or uninstalling an existing deployment. These need explicit reviewed procedures and acceptance.

## Required acceptance

- Repeated builds from the same clean source, pinned dependencies/toolchain and selected release inputs produce matching unsigned archive/manifest bytes; distinguish measured reproducibility from intended determinism.
- Verify raw signature interoperability with trusted OpenSSL, including the exact NUL domain and final LF. Independently authenticate the verifier companion before executing it.
- Reject wrong keys, changed signature/manifest/archive, wrong version/target, unknown format, missing files and (format 2) missing, unbound or tampered SBOMs without publishing a destination.
- Exercise archive path/type/duplicate/size/expansion attacks, truncation, cancellation, destination collision and source-file replacement. Prove no writes outside owned staging and no deletion of unrelated data.
- Confirm secrets are absent from manifests, checksums, build logs, receipts and archives. Tests use disposable keys; publishing those tests is not production trust provisioning.
- Run safe commands from extracted Linux binaries and qualify a fresh isolated service installation with explicit artifact provenance, normal cleanup and preservation of existing applications.
- Verify that each shipped SBOM and `THIRD_PARTY_NOTICES` is a signed-manifest entry whose digest matches the extracted bytes, that SBOM/notice bytes are identical across repeated builds, and that a missing/unrecognized license or a module-cache hash mismatch refuses the build.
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
