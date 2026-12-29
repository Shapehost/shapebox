# Signed release archives and trust bootstrap

**Beta packaging ([U5](decisions-brief.md#upgrade-and-release)).** Ship the control plane and node agent together in a single signed Linux amd64 archive. [Compose](control-plane-compose.md) remains development-only. The [validation report](reports/m1-signed-release-archives-2026-11-14.md) covers bounded archive verification, bootstrap and fresh service installation. Runtime and upgrade qualification remain separate.

## Trust boundary

A release signature authenticates bytes to an independently trusted Ed25519 public key. It does not establish that the signer is trustworthy, that the source was reviewed, that a release is current, or that its binaries are safe to execute. An unsigned checksum authenticates nothing by itself.

**All release builds so far use disposable test keys.** No production release has been published. The owner selected offline Ed25519 custody with a sealed backup ([K1](decisions-brief.md#keys-and-custody)). Production key provisioning, independent public-key distribution and revocation procedures remain outstanding. Rotation is deferred past beta.

Operators obtain the publisher public key through a separate authenticated channel and pin it as an explicit PEM input. A key downloaded beside the archive cannot bootstrap its own trust. The manifest key ID identifies the selected key; it is not a trust decision. The initial qualification uses a disposable test signing key only. Production key provisioning, custody, rotation/revocation and distribution are not delivered by this slice.

Do not run an unverified downloaded `shapebox` to decide whether that same download is authentic. The release provides a standalone verifier companion that must first be authenticated using the independently trusted public key and an already trusted local OpenSSL executable. The independently verified manifest binds the exact `bin/shapebox` checksum/size and applicable target/version; the standalone companion must match that authenticated entry. Only after successful independent signature and checksum verification may the downloaded verifier execute. There is no separate trust-bearing companion manifest: authenticate the release manifest before parsing its `bin/shapebox` entry, then verify the companion size/hash. Never replace this step with executing a bundled self-check.

## Manifest and archive contract

The manifest is strict canonical JSON followed by one LF. The detached signature is exactly 64 raw Ed25519 bytes over the concatenation of `shapebox/release-manifest/v1`, one NUL byte, and those exact manifest bytes (manifest format 4; see [Format 4](#format-4-the-shapebox-release)). The NUL is part of the signing domain; it must not be omitted or replaced with printable `\\x00`. The independently supplied PEM key must match the signed key identifier.

The manifest binds format/product, explicit release version, source commit, pinned Go toolchain, target OS/architecture, archive basename/size/SHA-256 and sorted exact file paths/sizes/hashes/modes. The initial target is Linux amd64 with Go 1.27.3. The verifier requires an explicit expected version and target. A valid older signed artifact remains valid if the operator explicitly selects it: there is no freshness, automatic update or anti-rollback guarantee.

The format bounds are 64 KiB manifest, 256 MiB archive, 128 MiB per file, 512 MiB aggregate file bytes and at most 64 entries. Only the approved regular-file layout and modes are accepted. Noncanonical manifests, unknown/duplicate fields, unsupported versions, path traversal, links, special files, duplicate/unlisted entries and mismatched sizes/hashes must fail closed.

Verification authenticates the manifest and archive before publishing extracted files. Extraction keeps ownership of its private staging directory, uses no-overwrite destination publication, and verifies each expected file. It must not execute binaries, install services, create accounts, alter existing configuration or remove a pre-existing destination. Cancellation and error cleanup remove only resources owned by that invocation.

Extraction faults (REL-10). A failed filesystem step is reported as a typed `release.ExtractError` naming the step (`stage`, `mkdir`, `create`, `write`, `chmod`, `sync`, `dirsync`, `stagesync`, `rename`, `parentsync`) and wrapping the errno, so a full filesystem shows as `ENOSPC`. Every failure before publication, including a refused write, a failed file or directory fsync and a failed rename, removes the private staging directory and leaves nothing at the destination, so the same command can be retried. If the parent-directory fsync fails after the rename, the tree is moved back under its staging name and removed, so that case is retryable too. Only if that move back also fails does the complete, verified tree stay at the destination, and the error then says so (`Published`). Size bounds are checked on the signed manifest before anything is staged. A process killed mid-extract can leave only a `.release-<random>` staging directory beside the destination, never a partial destination. A later extraction does not remove it, because it does not own it. Remove it by hand once no extraction is running. Tests inject a fault at every step and also make the kernel refuse a write with `RLIMIT_FSIZE` (`internal/release/extract_fault_test.go`, `extract_fsize_linux_test.go`).

## Format 4: the shapebox release

Rename slice R5 ([rename plan](design/rename-shapebox.md) §4.3.2, owner answer Q6) changed the signed product and the signature domain together in manifest format 4: product `shapebox`, domain `shapebox/release-manifest/v1`, archive and companion names `shapebox-<vSemVer>-linux-amd64.*`, the CLI at `bin/shapebox` with `sbom/shapebox.spdx.json`, and the compatibility record at `share/shapebox/compat.json`. Format 4 keeps every rule of formats 2 and 3 below (SBOMs, licence files). `release-build` signs only format 4, and `shapebox release verify|extract` accepts only format 4: it refuses formats 1 to 3 with `release_manifest_format_unsupported`, naming the format it found. The rename release is a fresh reinstall (Q3), so nothing verifies both.

Formats 1 to 3 are the pre-rename releases: product `agents-cloud`, domain `agents-cloud/release-manifest/v1` (frozen, never reused), `bin/vmctl` with the `.vmctl` companion and `share/agents-cloud/compat.json`. They stay verifiable by their own tools at their own commits: `scripts/release/verify-bootstrap-v3.py` (formats 1 to 3) or the pinned `verify-bootstrap.py` (format 1), both byte-identical, and then the authenticated `vmctl` companion that each such release ships. The format 2 and 3 paragraphs below describe the rules format 4 inherits; where they name `bin/vmctl` or an older default they describe those releases.

## Producer outputs

For a selected version, the fixed output basenames are `shapebox-<vSemVer>-linux-amd64.tar.gz`, the same base plus `.manifest.json`, `.manifest.sig`, and `.shapebox`. The `.manifest.sig` is raw 64-byte signature data; `.shapebox` is byte-identical to archive entry `bin/shapebox`. The key ID is SHA-256 of the Ed25519 public key's PKIX DER representation.

Each archive also contains the project's `LICENSE` (Apache-2.0) and `NOTICE` at the archive root (mode 0644, copied verbatim from the clean source tree under the same rules as the packaging files; the build refuses if either is missing, empty, oversized or linked, or if `LICENSE` is not a recognized licence text), `THIRD_PARTY_NOTICES`, one `sbom/<binary>.spdx.json` per shipped binary (see [SBOMs and third-party notices](#sboms-and-third-party-notices)), and the four reviewed packaging files `share/systemd/shapebox-control-plane.service`, `share/systemd/shapebox-control-plane-backup.service`, `share/systemd/shapebox-control-plane-backup.timer` and `share/sysusers.d/shapebox-control-plane.conf` (`internal/releasebuild/build.go`, `packaged`; their names change with the on-host rename, R8) (mode 0644, copied verbatim from the clean source tree; the build refuses a missing, empty, oversized or linked source). They are ordinary archive entries, so their sizes and SHA-256 digests are listed in the signed manifest `files` array and the signature covers them. A build given a compatibility declaration (`release-build --compat`) also ships `share/shapebox/compat.json`. No manifest field was added for them, so manifests signed before this change (four `bin/*` entries only) still parse and verify exactly as before with the verifier of their own release (formats 1 to 3; see [Format 4](#format-4-the-shapebox-release)).

Mandatory SBOMs (REL-11, verifier part). Manifest `format` 2 makes the SBOMs mandatory, and the signature covers the format number. The verifier accepts a format-2 manifest only if every `bin/<name>` entry has exactly one `sbom/<name>.spdx.json` entry (mode 0644, 1 byte to 4 MiB), there is no other `sbom/` entry, and no binary is nested. It then checks each SBOM's bytes against their signed digest. The current verifier requires valid UTF-8, unique JSON member names and exact spelling of the fields it reads. It allows unrelated SPDX metadata. Each SBOM must be an SPDX 2.3 document with exactly one `DESCRIBES` relationship from `SPDXRef-DOCUMENT`. The relationship must name a nonempty identifier distinct from the document ID. No package may reuse the document ID. Files and snippets may reuse neither the document ID nor the described package ID. The optional `documentDescribes` field must contain a list with exactly the described package ID. Both readers reject `null` and an empty list. Any inverse `DESCRIBED_BY` relationship for the document must agree with that binary. The described package must be named `bin/<name>`, carry the manifest version, and have exactly one `SHA256` checksum equal to the signed digest of that binary. No other package may claim a `bin/` name. A format-2 release that fails any of these checks does not verify, and extraction publishes nothing. Format 1 is unchanged, in the same way that #684 left releases without `compat.json` unchanged: its SBOM entries are ordinary files that nothing requires or interprets, and its receipt is byte-identical. Formats 3 and 4 keep every format-2 rule. `THIRD_PARTY_NOTICES` is not required by format 1 or format 2.

Mandatory licence files (REL-04). Manifest `format` 3 keeps every format-2 rule and also requires `LICENSE`, `NOTICE` and `THIRD_PARTY_NOTICES` at the archive root, each mode 0644 and at least 1 byte (`LICENSE` and `NOTICE` at most 64 KiB). A format-3 manifest without them, or with them nested, renamed, empty, executable or oversized, can be neither signed nor verified, and extraction publishes nothing; their bytes are bound by the ordinary signed per-file digests. The verifier does not interpret their text. Format 1 and format 2 are unchanged: releases signed before this change, including the M5 lab releases (format 1, no `LICENSE` or `NOTICE`), verify exactly as before, and a licence file there is an ordinary entry. A format-3 manifest lowered to 2 or 1 breaks its signature. Format 3 was the producer default from 2026-12-06 (owner decision, applied after the M5 track closed) until format 4 (R5), which keeps every format-3 rule. Pre-rename format 1 to 3 releases follow the pre-rename helpers (see [Format 4](#format-4-the-shapebox-release)); release N, which `scripts/lab/release_n_build.py` builds at its own pinned revision with `--manifest-format 1` for the M5 payload, still follows the pinned `verify-bootstrap.py` path.

The producer accepts `--repository`, `--output`, `--version`, `--signing-key-file` and optional `--go`, `--manifest-format` (only 4; any other value is refused) and `--compat` (see [Release compatibility record](#release-compatibility-record)). It requires a new private output directory outside the checkout and clean tracked/untracked Git state before and after building. Five Linux amd64 binaries (`control-plane`, `control-plane-recovery`, `guest-agent`, `node-agent`, `shapebox`) use CGO disabled, trimpath, disabled VCS embedding and an empty build ID. These inputs describe intended deterministic construction; repeated-build equality was observed for the exact final lab inputs; broader reproducibility is not claimed.

## Release compatibility record

Slice U1 of the [node service upgrade design](design/node-service-upgrade.md) (§3.2, INS-01) adds an optional compatibility record, `share/shapebox/compat.json` in format 4 (`share/agents-cloud/compat.json` in formats 1 to 3). It is an ordinary signed-manifest entry (mode 0644), so it is signed by the same release key and domain as every other file. No new key, signing domain or trust input is introduced; release-key custody stays the open D-04 / REL-02 decision (design Q7).

- **Producer.** `release-build --compat <path>` names a tracked, repository-relative declaration. It holds every record field except `source_commit`, which the build fills from the clean revision it builds. The build refuses a missing, unknown, case-variant or duplicate key, a null, trailing data, a `release` other than `--version`, any out-of-bounds value, and a path that is absolute, unclean, outside the checkout or linked. It writes the one canonical encoding: compact JSON in field order, followed by one LF. Without `--compat` no record ships, and the archive is byte-identical to one built before U1.
- **Record (version 1).** `version` (1), `release` and `source_commit` (both must equal the manifest), `cp_min_schema_version` (1–9999, the newest migration number the release needs), `node_rollback_floor` (a release version no newer than `release`), `helper_start_writes_state` (no default), `preflight_digest_version` (1 or 2), `snapshot_format` (`[a-z0-9][a-z0-9._-]{0,63}`) and `transition_from` (sorted, unique SHA-256 hex values, at most 64, never null). The record is at most 8 KiB. For [publication key ID reports](operator/upgrade.md#publication-key-id-reports-0103), declare a minimum schema of at least 103. Earlier control planes reject the extra field. Releases that require [customer reservations](operator/upgrade.md#customer-preview-reservations-0104) need at least 104. Those that require [customer proof history](operator/upgrade.md#customer-preview-proofs-0105) need at least 105. Releases that use [assignment commitments](operator/upgrade.md#customer-preview-assignments-0106) need at least 106. The [withdrawal ledger](operator/upgrade.md#customer-preview-withdrawals-0107) requires at least 107. [Customer route bindings](operator/upgrade.md#customer-preview-route-bindings-0108) require at least 108. Releases using [inventory freshness checks](operator/upgrade.md#inventory-freshness-0109) require at least 109. The [upgrade heartbeat observation](operator/upgrade.md#upgrade-heartbeat-observation-0110) requires at least 110. The [restore history index](operator/upgrade.md#publication-restore-history-0111) requires at least 111. [Restore attempt history](operator/upgrade.md#publication-restore-attempts-0112) requires at least 112. Archive verification alone cannot establish which schema is running.
- **Verifier.** `shapebox release verify|extract` checks the record with the strict reader when the manifest lists it. A record that is not byte-equal to its canonical encoding fails verification, and extraction then publishes nothing. The receipt gains a `compat` object (`sha256` of the signed bytes and the decoded `record`) only when the release carries one. A release without the record still verifies, with an unchanged receipt. Per the design, such a release can be an upgrade source but never an upgrade target.
- **Record version 2 (REL-05 A1).** Version 2 is version 1 plus `security_epoch` (an integer 0–65535) after `node_rollback_floor`, as the [release anti-rollback design](design/release-anti-rollback.md) §3.1 describes. A version 2 record always carries the field, even at 0, and a version 1 record never does, so version 1 records keep their exact bytes. A version 1 record, and a release without `compat.json`, have epoch 0. The strict reader accepts the canonical bytes of either version and refuses any other form (a missing, null, negative, out-of-range, non-integer, moved or duplicated epoch). A verifier from before A1 refuses a version 2 record, which is acceptable because each release is verified with its own authenticated `shapebox`.
- **Compiled epoch (REL-05 A1).** `internal/securityepoch` holds `Current`, the epoch every binary of a source tree carries, and the tracked epoch history (baseline 0, each later entry one higher with a first release and an advisory, ending at `Current`; a source test checks the form). `Current` is 0. `release-build` reads `Current` from the clean source it builds and refuses a declaration whose `security_epoch` differs, and a version 2 declaration from a source tree without the constant. A version 1 declaration builds unchanged while `Current` is 0. Who may bump an epoch is open (design §6 Q1).
- **Asserted floor (REL-05 A1).** `shapebox release verify|extract --min-security-epoch N` (decimal 0–65535, optional) refuses an authentic release whose epoch is below `N` with `release_below_security_floor`, after every other check, and extraction then publishes nothing. A release without `compat.json` or with a version 1 record counts as epoch 0, so `N ≥ 1` refuses it. Without the flag, or with `N = 0`, nothing is checked and the receipt is byte-identical (pinned for a release without `compat.json` and with a version 1 record; R5 re-measured both pins for format 4). The verifier reads no installed state. The receipt reports a version 2 epoch through the existing `compat.record`.
- **Upgrade targets.** The control plane requires a compatibility record, preflight digest version 2 and a minimum schema no higher than the reviewed control-plane schema. At issuance it checks the reviewed schema against the running version and the reviewed security floor against the database floor. The installer checks the declared minimum against the authorized schema. Upgrade planning preserves the data rollback floor, and interruption review checks the predecessor against the declared rollback floor. Standalone verification checks the record’s form and any requested epoch floor. It cannot establish that the declared values are accurate. Testing `helper_start_writes_state` still requires a real helper on a drained workspace.

## SBOMs and third-party notices

Format choice: SPDX 2.3 JSON (ISO/IEC 5962). It records per-file SHA-256 hashes for the vendored browser files, is widely consumed, and can be emitted with the standard library alone; no third-party Go dependency was added.

`release-build` reads the module build info embedded in each freshly built binary (`debug/buildinfo`: main module, Go version, every linked module's path, version and `h1:` sum) and writes `sbom/<binary>.spdx.json`. Each document describes the binary (SHA-256, size, source commit), the Go standard library, every linked Go module, and, only for binaries that actually link `internal/httpapi` (currently `control-plane`), the vendored xterm.js, xterm addon-fit, noVNC and its bundled pako. The vendored entries come from `internal/httpapi/vendor/manifest.json` and `novnc/provenance.json`; the build refuses if any vendored file's SHA-256 differs from its provenance record, if a file is present but unlisted, or if a recorded local patch does not match the shipped hash. For Go modules the build recomputes the module-cache directory hash and refuses if it does not equal the `h1:` sum embedded in the binary, so license text is only taken from the exact linked source. When several binaries share a dependency, the producer checks each binary's recorded sum against the verified component before reusing its license files. This includes the effective module of a versioned replacement. Local `replace` directives are refused.

Determinism: documents are rendered from sorted inputs with fixed field order. The SPDX `created` field is the fixed epoch `1970-01-01T00:00:00Z` (like the tar mtime), not the build time, and `documentNamespace` is a non-resolvable `https://spdx.invalid/...` URI containing the binary digest. Repeated builds of the same clean source with the same module cache produced byte-identical archives, manifests and signatures in a local two-build run with a disposable key (the M7-05 worker run); this is measured for that run, not a general reproducibility claim.

`THIRD_PARTY_NOTICES` lists every component, which binaries use it, its heuristically recognized SPDX license identifier, and the verbatim license/NOTICE files (identical texts are printed once with the components they cover). Sources: module-cache license files, the Go toolchain `LICENSE` from `GOROOT`, and the vendored libraries' license files. The identifiers come from a text-fingerprint recognizer (Apache-2.0, MPL-2.0, MIT, ISC, BSD-2/3-Clause, Unlicense); they are not legal conclusions. In each SBOM the described binary's `licenseDeclared` is the identifier recognized in the shipped `LICENSE` (`Apache-2.0`), and its `licenseConcluded` stays `NOASSERTION` because the binary also links the components under their own licences. noVNC's `licenseDeclared` is `MPL-2.0` (only when its licence file is recognized as such); every other component's `licenseDeclared`, and every `licenseConcluded`, stays `NOASSERTION`, with the recognized identifiers in the package comment. The `THIRD_PARTY_NOTICES` header names the project licence and points at `LICENSE` and `NOTICE`.

**Fail closed:** the build refuses (and publishes nothing) if any linked module, the Go toolchain or any vendored library has no recognizable root license file, if module-cache content does not match its recorded hash, or if build info cannot be read. The command prints the non-secret reason, for example `github.com/x/y v1.0.0 has no recognizable license file`. An unrecognized license text must be reviewed by a person and the recognizer extended deliberately; there is no override flag.

Known limits:

- The project is licensed Apache-2.0 ([LICENSE](../LICENSE), [NOTICE](../NOTICE); owner decision G4, 2026-12-05). Releases built before this change (all M5 lab releases) carry neither file and say in `THIRD_PARTY_NOTICES` that the project has no licence file; they stay valid. Format 4 inherits the mandatory licence files from format 3.
- The owner chose public GitHub publication for the modified MPL-2.0 noVNC source. See the [source publication checklist](#source-publication-checklist) and [NOTICE](../NOTICE). The builder does not create a source archive.
- SBOMs describe what the binaries link, not the guest images, Compose images, PostgreSQL, Firecracker or kernel artifacts; those are out of scope here.
- [Separate metadata verification](#verify-metadata-without-the-archive) checks the supplied SBOMs and notices against the signed format 4 manifest. There is no independent SBOM signature or attestation. Subject binding cannot establish the completeness or truth of the listed components.
- [SECURITY.md](../SECURITY.md) explains private reporting. Under the [beta policy](supported-versions.md#beta-release-policy), only the latest beta receives fixes. Planned Linux host or Firecracker support withdrawals get 30 days’ notice. Urgent security changes get immediate notice.

## Operator sequence

1. Select the intended release and target explicitly. Obtain and protect the independently authenticated public key. Keep signing private keys outside the source tree and release output; use protected file/descriptor input, not arguments containing secrets, environment variables or logs.
2. Use trusted OpenSSL to verify the raw release signature over the exact domain-prefix/NUL/manifest bytes. Only then parse the authenticated manifest, locate `bin/shapebox`, and compare both its size and SHA-256 with the downloaded `.shapebox` companion. Stop on any mismatch, unsupported algorithm or ambiguous verification result.
3. Run the authenticated verifier with the selected public key, expected version/target, manifest, raw signature and archive. Do not automatically fetch or trust a replacement key.
4. Extract only into a new destination. Keep the signed manifest and verification receipt as non-secret provenance. Check explicit failures rather than assuming an existing directory is a successful replay.
5. After extraction, review `LICENSE`, `NOTICE`, `THIRD_PARTY_NOTICES` and the `sbom/*.spdx.json` files against your own license and vulnerability-scanning policy; they were authenticated as signed-manifest entries together with the binaries.
6. Use the existing fresh-only installation procedure with the verified extracted artifacts and separately provisioned protected configuration/ticket inputs. Existing installation/replay checks remain authoritative. Extraction is not installation; service health is not enrollment, runtime qualification or Ready proof.

This slice does not authorize in-place upgrade, automatic downgrade, adoption of foreign units/directories, signing-key rotation, or uninstalling an existing deployment. These need explicit reviewed procedures and acceptance.

## Required acceptance

- Repeated builds from the same clean source, pinned dependencies/toolchain and selected release inputs produce matching unsigned archive/manifest bytes; distinguish measured reproducibility from intended determinism.
- Verify raw signature interoperability with trusted OpenSSL, including the exact NUL domain and final LF. Independently authenticate the verifier companion before executing it.
- Reject wrong keys, changed signature/manifest/archive, wrong version/target, another format, product or signature domain, missing files, missing, unbound or tampered SBOMs and missing or malformed `LICENSE`, `NOTICE` or `THIRD_PARTY_NOTICES` without publishing a destination.
- Exercise archive path/type/duplicate/size/expansion attacks, truncation, cancellation, destination collision and source-file replacement. Prove no writes outside owned staging and no deletion of unrelated data.
- Confirm secrets are absent from manifests, checksums, build logs, receipts and archives. Tests use disposable keys; publishing those tests is not production trust provisioning.
- Run safe commands from extracted Linux binaries and qualify a fresh isolated service installation with explicit artifact provenance, normal cleanup and preservation of existing applications.
- Verify that each shipped SBOM and `THIRD_PARTY_NOTICES` is a signed-manifest entry whose digest matches the extracted bytes, that SBOM/notice bytes are identical across repeated builds, and that a missing/unrecognized license or a module-cache hash mismatch refuses the build.
- Review the exact final source and evidence before release/merge. No qualification is inferred solely from source compilation.

## Beta distribution and verification scope

The [format 4 build](reports/format4-rebuild-2026-12-14.md#joint-network-rehearsal-build) includes the control plane, recovery tool, guest agent, node agent and CLI. Its manifest also binds the control-plane and backup services, backup timer and sysusers definition. Installation is an explicit [operator step](operator/install.md).

An offline check of both builds at `47b436e89` matched all 17 regular files to their manifest sizes, hashes and modes, including five Linux amd64 executables. The four service and account files matched the repository bytes. On Ubuntu 24.04 ARM64, systemd 255 verified the three unit files against the archived executable paths. The sysusers dry run proposed UID and GID 61003. No account was created, service started or archived binary executed.

## Independent verifier bootstrap helper

Use `scripts/release/verify-bootstrap-v4.py` only from independently reviewed/trusted source, not an unsigned downloaded helper. It accepts only signed manifest format 4 (product `shapebox`, domain `shapebox/release-manifest/v1`) and reports the format in its receipt; the format rules (SBOMs, licence files) are then enforced by the authenticated companion's `shapebox release verify`. The pre-rename helpers stay byte-identical for pre-rename releases: `scripts/release/verify-bootstrap-v3.py` accepts formats 1 to 3 under the `agents-cloud` domain and `bin/vmctl`, and `scripts/release/verify-bootstrap.py`, pinned by the historical M5 runbook, accepts only format 1. Each refuses the other's releases. Select a trusted local OpenSSL supporting Ed25519 `pkeyutl -rawin` (the Mac system LibreSSL is not qualification evidence). For example, with all release inputs in an operator-owned protected directory:

```text
python3 /TRUSTED/CHECKOUT/scripts/release/verify-bootstrap-v4.py --openssl /usr/bin/openssl --trusted-key /PROTECTED/publisher.pem --manifest /PROTECTED/shapebox-v1.2.3-linux-amd64.manifest.json --signature /PROTECTED/shapebox-v1.2.3-linux-amd64.manifest.sig --companion /PROTECTED/shapebox-v1.2.3-linux-amd64.shapebox --version v1.2.3
```

The helper never executes the companion. It checks Ed25519 PKIX DER/key ID, authenticates the exact domain-prefixed manifest with OpenSSL before parsing, and checks the signed format, product/version/target and that exactly one `bin/shapebox` entry matches the companion's size/hash. Its limited parser is not a replacement for the full archive verifier. `scripts/release/test_verify_bootstrap_v4.py` mocks OpenSSL, signs format 1 to 4 manifests with a real OpenSSL 3 under both domains, checks that the v3 helper still verifies the pre-rename lab releases on the machine and that v4 refuses them, and, with `SHAPEBOX_TEST_RELEASE_DIR`, verifies a real test-key `release-build` output. `scripts/release/test_verify_bootstrap_v3.py` keeps the format 1 to 3 interoperability and lab-release checks of the v3 helper.

Every input path must be absolute and canonical, with no symlink components. All parent directories must be root/current-user owned and not group/world writable; files must be singly linked regular no-follow inputs with the same ownership/write restrictions. Thus `/tmp` and `/private/tmp` are not acceptable protected input/extraction parents. The signing builder also rejects ignored files and assume-unchanged/skip-worktree index entries; use a clean isolated checkout and explicit Go 1.27.3 executable with local toolchain selection.

Verification does not defend against a malicious concurrent process with the same effective user or root replacing files after verification. Keep the companion and trusted key in the protected directory until execution, and do not treat the emitted path as an immutable file descriptor or a guarantee about a later reread.

After independently authenticating the companion, grant owner execute
permission on the verified file if needed with
`chmod u+x /PROTECTED/shapebox-v1.2.3-linux-amd64.shapebox`.
Then run both commands from the protected directory.

```text
/PROTECTED/shapebox-v1.2.3-linux-amd64.shapebox release verify --manifest /PROTECTED/shapebox-v1.2.3-linux-amd64.manifest.json --signature /PROTECTED/shapebox-v1.2.3-linux-amd64.manifest.sig --archive /PROTECTED/shapebox-v1.2.3-linux-amd64.tar.gz --trusted-key /PROTECTED/publisher.pem --version v1.2.3 --os linux --arch amd64
/PROTECTED/shapebox-v1.2.3-linux-amd64.shapebox release extract --manifest /PROTECTED/shapebox-v1.2.3-linux-amd64.manifest.json --signature /PROTECTED/shapebox-v1.2.3-linux-amd64.manifest.sig --archive /PROTECTED/shapebox-v1.2.3-linux-amd64.tar.gz --trusted-key /PROTECTED/publisher.pem --version v1.2.3 --os linux --arch amd64 --destination /PROTECTED/new-release
```

These commands describe verification and extraction. See the [operator guide](operator/install.md) for fresh installation requirements.

## Source publication checklist

For new builds, `NOTICE` names the public repository and `THIRD_PARTY_NOTICES`
links directly to the patched noVNC file. Check that the link equals
`https://github.com/Shapehost/shapebox/blob/<source_commit>/internal/httpapi/vendor/novnc/core/rfb.js`
with the full 40-character commit from the authenticated manifest. The
builder renders this link offline. A matching file on another revision
cannot establish availability at the release commit. The
[14 December comparison](reports/m7-source-publication-2026-12-14.md)
shows why the earlier lab build remains on hold.

1. Verify and extract the archive with the [operator sequence](#operator-sequence) through step 4. Record the authenticated manifest digest and full `source_commit`. Use a clean source checkout containing that exact commit.
2. Check that the release commit is available through a public branch or tag of [Shapehost/shapebox](https://github.com/Shapehost/shapebox). Record the public reference and commit URL. A public repository alone does not establish that the release commit is available.
3. Save the following Bash script outside the checkout. From the repository root, run it with the full verified commit as its only argument. It compares five anonymous downloads with the Git blobs and stops on any failure.

```bash
set -eu
commit=${1:?pass the verified full source_commit}
[[ $commit =~ ^[0-9a-f]{40}$ ]] || exit 2
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
base="https://raw.githubusercontent.com/Shapehost/shapebox/$commit"
for file in LICENSE NOTICE internal/httpapi/vendor/novnc/{LICENSE.txt,provenance.json,core/rfb.js}; do
  git --no-replace-objects show "$commit:$file" > "$tmp/expected"
  code=$(curl -q --fail --silent --show-error --max-time 30 "$base/$file" -w '%{http_code}' -o "$tmp/public")
  test "$code" = 200
  cmp "$tmp/expected" "$tmp/public"
  digest=$(shasum -a 256 < "$tmp/public") || exit 1
  digest=${digest%% *}
  [[ $digest =~ ^[0-9a-f]{64}$ ]] || exit 1
  printf '%s  %s\n' "$digest" "$file"
done
```

4. Compare the downloaded `LICENSE` and `NOTICE` digests with the signed manifest entries. Compare the patched `core/rfb.js` digest with both the noVNC provenance record and the control-plane SPDX file entry. Review the patch list for any additional modified files and repeat the comparison for each. Check the upstream notice texts and source references in `THIRD_PARTY_NOTICES`. Compare browser versions in the notices and SPDX document with the source records described below.
5. Retain the UTC check time, reference, manifest digest, comparison results and reviewer decision with the release evidence. Hold publication of binaries if source availability or any comparison is unresolved. Recheck availability throughout distribution.

### Optional offline Go build information check

The [Linux AMD64 CI job](ci.md#linux-amd64-archive-test) requires this
comparison for its disposable signed archive. It uses both the archive
and the module cache. The job fails if a required ZIP is missing, even
when the extracted module directory still exists.

After verifying and extracting the archive, run this check in the local
source repository. Supply a trusted Go 1.27.3 executable outside the
extraction, with an absolute path ending in `go`. Use a private, quiescent
extraction directory and a temporary directory with space for one binary.

```sh
python3 -IB scripts/lab/release_source_buildinfo.py \
  --go "$TRUSTED_GO" --manifest "$MANIFEST" \
  --manifest-sha256 "$AUTHENTICATED_SHA256" --extracted "$EXTRACTED"
```

The [offline checker](../scripts/lab/release_source_buildinfo.py) hashes
the five executables against the authenticated manifest. For each program
it compares the SPDX digest, version and byte count with the manifest.
It also checks the declared and concluded licences and the exact binary
comment from the [producer](../internal/releasebuild/sbom.go). It runs the
trusted tool's `go version -m -json` on a temporary, non-executable copy
of each verified binary. It compares each program's embedded module paths,
versions and sums with its SPDX inventory, the combined notices and local
Git's `go.sum` for the release commit. This catches a module missing from
both generated documents. No shipped program runs. The check is separate
from public availability, licence review and signature verification.
See the [local results](reports/m7-05-go-notices-2026-12-16.md#offline-build-information).

If you retained the eight metadata files but removed the extracted programs,
append `--archive "$ARCHIVE"` to the same command. Keep `--extracted`
pointing to the verified metadata directory. The [archive reader](../scripts/lab/release_source_archive.py)
checks the compressed size and SHA-256 before inspection. It streams the
ordered USTAR entries, checks their headers, contents and padding against
the release format and manifest, and rejects trailing data. It writes one
temporary program at a time and removes it after inspection. Keep both
inputs unchanged throughout the check.

Save the JSON result with the authenticated manifest digest. The
`binary_input.mode` field identifies `extracted` or `archive`. Only a
successful archive comparison reports the compressed SHA-256, byte size
and total number of checked entries in `binary_input`. These fields
describe the replay and carry no local paths or signature attestation.

To check Go licence and NOTICE text too, append
`--module-cache "$GOMODCACHE"` with an absolute path to the populated
local Go module cache. Use an intact trusted Go installation with
`LICENSE` next to the `bin` directory. The [text checker](../scripts/lab/release_source_licences.py)
recomputes each module's Go checksum from the cached ZIP and compares
root licence and notice files and the toolchain licence with the combined
notices. It requires the ZIPs even if the unpacked modules are present.
It never downloads modules.

Add `--browser` in either archive or extracted mode from a Git checkout
containing the authenticated manifest commit. The checker reads that
commit's blobs, compares LICENSE and NOTICE, and verifies browser licence
texts and vendor hashes against the notices, provenance and SPDX inventory.
The JSON `browser_checks` object reports `browser_licences` and
`vendor_payloads`.

Add `--packaging` to compare the signed sizes, modes and SHA-256 digests
of the three systemd units and sysusers configuration with regular Git
blobs under `packaging/` at the same commit. The archive entries must
use mode 0644. The JSON `packaging_sha256` map records the four source
digests. Both Linux AMD64 reproduction builders require the browser and
packaging checks. Use the public source checker below to establish publication
on main separately.

### Automated comparison for a release on main

After operator verification and extraction, run the
[public source checker](../scripts/lab/release_source_check.py) from a
clean checkout containing the release commit and current public main
history. Use Python 3.9 or newer on macOS or Linux. Keep the extraction
directory private and unchanged. Supply the manifest SHA-256 recorded
during authentication, independently of the files being compared.

```sh
python3 -IB scripts/lab/release_source_check.py \
  --manifest "$MANIFEST" --manifest-sha256 "$AUTHENTICATED_SHA256" \
  --extracted "$EXTRACTED"
```

The checker supports the current Linux AMD64 format 4 and reviewed noVNC
1.7.0 patch set. Before contacting GitHub it compares eight extracted files
with the authenticated manifest. These are the five SPDX documents,
`LICENSE`, `NOTICE` and `THIRD_PARTY_NOTICES`. It compares each SPDX program with the manifest, including the version,
size, digest and licence declarations. It reads the public main reference
and downloads sixteen files over anonymous HTTPS with no redirects.
It compares the five files above, three additional licence files for
pako, xterm.js and addon-fit, and two version records with Git at the
release commit. Both `go.mod` and `go.sum` must also match that commit
byte for byte. The checker requires regular Git files and records all
sixteen SHA-256 digests in `public_sha256`. It checks the four public
packaging files against
the [local Git and signed manifest comparison](../scripts/lab/release_source_packaging.py).
It checks the source link, patch list, control-plane
SPDX entries and attributed licence text in the notices.

The [Go comparison](../scripts/lab/release_source_go.py) checks all five
programs against `go.sum` from local Git at the release commit. The
Go and browser checks require exactly one `DESCRIBES` relationship from
`SPDXRef-DOCUMENT` to the shipped binary. Any `documentDescribes` list
or inverse `DESCRIBED_BY` relationship for the document must agree.
Packages, files, snippets and the document must have distinct IDs.
Each relationship must refer to elements in that document. The checker
requires one static link from the binary to each Go dependency. Only the
control plane may contain vendored browser packages, and each package
must own the files listed for it in the reviewed source. The checker
rejects additional relationship types, including a dynamic link alongside
a static one. It accepts a matching inverse description and unrelated
file or snippet IDs subject to the browser inventory checks.
The source comparison requires the producer's SPDX data licence
`CC0-1.0`, fixed timestamp `1970-01-01T00:00:00Z` and sole creator
`Tool: shapebox-release-build`. Go and browser dependencies must set
`filesAnalyzed` to the JSON boolean `false` and `copyrightText` to
`NOASSERTION`. These checks apply to the current release source comparison.

The builder uses `sourceInfo` for programs and Go module hashes. The
standard library, browser packages and browser files must omit that field.
An empty string or explicit null also fails review.
Only the program and shipped browser files carry SPDX `checksums`.
Dependency packages must omit the field, including empty lists and null.
Both the builder and source checker require the noVNC release page and
GitHub archive URL to identify the reviewed version. This comparison
does not fetch or independently authenticate an upstream archive.

Each document must match the current producer's source statements in both
`creationInfo.comment` and the binary package's `sourceInfo`. A second
revision in either statement fails comparison. The checker also compares
the document name and namespace with the described program, version,
target and SHA-256. It treats the namespace as an identifier and never
requests its URL.

Each Go and browser dependency must have exactly one package manager
reference of type `purl`. The checker reconstructs the package URL from
the dependency name and version. Go module paths use lowercase and
`+incompatible` becomes `%2Bincompatible`. The Go toolchain uses
`pkg:golang/stdlib`. The browser comparison checks noVNC against its
GitHub package and pako and the two xterm packages against npm.

The checker also compares each dependency's download location. The
shipped programs have no external references. Their SPDX records must
set `filesAnalyzed` to false and use `NOASSERTION` for the download
location and copyright text. The noVNC comment must reproduce the
archive digest and local patch description from the reviewed provenance.
This checks the recorded claim without downloading the upstream archive.

Each Go module must have its full module hash, a matching static link in each consuming
program's SPDX document and a matching combined notice row. The standard
library must appear for every program. The checker compares recognized
licence labels across the SPDX comments, notice inventory and attribution
groups. Shared licence text can cover several modules. This comparison does
not independently extract build information from the executables or verify
upstream licence text. See the [local replay](reports/m7-05-go-notices-2026-12-16.md).

Use `internal/httpapi/vendor/manifest.json` for the xterm.js and
addon-fit versions and `internal/httpapi/vendor/novnc/vendor/pako/README.md`
for pako. Each record must fit within 64 KiB. The checker requires
one version per package across all five xterm.js and addon-fit entries,
one pako version statement and the noVNC release in its provenance file.
The archive builder and the publication checker both require the full upstream line
`https://github.com/nodeca/pako, based on pako version 1.0.3.` for
the current version, including the final period. A bare version statement
or a different upstream URL stops the build even if the README matches
the digest in the provenance file. Repeat the publication check against
the public source for the selected release.

Before generating SPDX, the [release builder](../internal/releasebuild/supplychain.go)
requires the exact noVNC 1.7.0 release source and one documented patch
to `core/rfb.js`. It checks the reviewed upstream digest and matches the
changed digest to the shipped file. Every listed payload must use the
literal path in the vendor tree. On a browser upgrade, review the new
source, upstream file and patch scope and update both the builder and
[independent notice check](../scripts/lab/release_source_notices.py).
Neither comparison downloads the upstream archive.

The [vendor comparison](../scripts/lab/release_source_vendor.py) reads
the full browser directory from local Git at the release commit. It checks
the two provenance records and compares every listed payload with its
recorded digest and SPDX entry. Missing or extra paths fail the check.
`vendor_payloads` counts those payloads, excluding the two records.
Each vendored SPDX file must carry the producer's `NOASSERTION` in
both `licenseConcluded` and `copyrightText`. This checks the recorded
declarations and leaves licence review to the reviewer. The two generated
outputs can agree on an incorrect version, so both must match source.
The notices must open with one Shapebox release heading identifying
`shapebox`, the control-plane SPDX version and the reviewed source commit.
The reader compares each of the four browser package comments with the
producer's licence attribution, including the noVNC archive and patch
description and the origin of the pako translation.
Each browser component must appear exactly once across all `Applies to:`
groups, even when another heading lists a different version.
The [earlier eight-file replay](reports/merged-build-2026-12-14.md#anonymous-source-replay)
predates these checks.

Retain the JSON output with the reviewer decision. The tool does not
verify signatures, decide legal compliance or approve distribution.
If main moved beyond local history, fetch the new public history and
rerun. Use the manual checklist for a tag or another branch. Stop on
any unresolved difference.

## Offline binary metadata rehearsal

Before packaging, the producer checks each binary's embedded Go settings
for `GOOS=linux`, `GOARCH=amd64`, `CGO_ENABLED=0` and `-trimpath=true`.
A missing or inconsistent setting, a repeated key or any `vcs` or `vcs.*`
stamp stops the build. These checks compare the toolchain's own metadata
with the target and the SPDX source description. They do not authenticate
the toolchain or change how existing archives verify.

To rehearse the five builds without keys, use a trusted checkout, the
pinned Go toolchain and a populated local module cache. The [offline
test](../internal/releasebuild/settings_test.go) checks the embedded
settings, empty Go build IDs, browser dependency placement and component
inventory. It creates no archive or signature.

```sh
GOPROXY=off GOTOOLCHAIN=local SHAPEBOX_TEST_RELEASE_SETTINGS=1 \
  go test -count=1 -v -run '^TestOfflineBinarySettings$' ./internal/releasebuild
```

### Rehearse source and notices offline

To include all eight unsigned documents, run the same test from a clean
checkout with no ignored or untracked files. Use Python 3.9 or newer,
the pinned Go toolchain and its populated default module cache including
ZIPs. Keep both tools on `PATH`.

```sh
GOPROXY=off GOTOOLCHAIN=local SHAPEBOX_TEST_RELEASE_SETTINGS=1 \
  SHAPEBOX_TEST_RELEASE_NOTICES=1 go test -count=2 -v \
  -run '^TestOfflineBinarySettings$' ./internal/releasebuild
```

Compare the two sets of SHA-256 values by filename. The test stages the
project licence, project notice, combined notices and five SPDX documents
in temporary storage using version `v0.0.0-offline`. The
[offline reader](../scripts/lab/release_source_smoke.py) compares the
project files and ten source inputs with local Git at the tested commit.
It checks each document's program hash, byte count, version and licence declarations,
the embedded module inventory, the browser records and the licence texts
from the module ZIPs and toolchain. The build information reader also
rejects version control stamps, matching the producer.

No key, manifest, archive or public source request is involved. Keep the
[public comparison](#automated-comparison-for-a-release-on-main) and
authenticated archive verification as separate release steps.

## Verify metadata without the archive

Use an independently authenticated Shapebox CLI and public key. If a
publisher supplies the format 4 documents separately, you can review
them before downloading executable payloads. Keep the manifest, raw
signature, key and receipt outside the metadata directory.

Stage exactly the following entries, preserving their relative paths.

- `LICENSE`, `NOTICE` and `THIRD_PARTY_NOTICES`
- `sbom/<name>.spdx.json` for every `bin/<name>` in the signed manifest
- `share/shapebox/compat.json` only when listed

Use absolute, normalized paths without symlinks. Protect the staging
area from concurrent writers. The directory tree and files must belong
to root or the caller, with no group or world write access and no special
mode bits. Use ordinary non-executable files with one link each. A private
directory with mode 0700 and copies with mode 0600 works. The receipt
reports the signed archive modes.

```sh
shapebox release verify-metadata \
  --manifest "$manifest" --signature "$signature" \
  --trusted-key "$trusted_public_key" --metadata-dir "$metadata_dir" \
  --version "$version" --os linux --arch amd64 \
  --min-security-epoch "$minimum_epoch"
```

Set the version and optional epoch floor independently of the download.
Omit the floor flag to skip that policy check. A missing compatibility
record has epoch zero. A successful JSON receipt says
`"operation":"verify-metadata"` and `"archive_verified":false`.
It identifies the documents checked, the source revision, key, manifest
and signature digests. The CLI compares each SPDX subject with its signed
binary entry. It never reads the binaries in this mode.

For installation, follow the [operator sequence](#operator-sequence)
including full archive verification. The builder still emits the complete
archive. A publisher can copy the entries above from a separately verified
extraction. The [disposable rehearsal](reports/release-metadata-2026-12-16.md)
checks this workflow without a production key.

## Format 4 publisher key file

Give the bootstrap helper a single Ed25519 public key in a headerless
`PUBLIC KEY` PEM block. Use LF or CRLF line endings. Omit surrounding
prose and extra blocks, even a second copy of the same key. The helper
checks that the decoded bytes match the public key OpenSSL reads. Obtain
the key independently of the release. A matching encoding alone cannot
establish who published it.

## Signing a reviewed candidate

On the isolated signing host, obtain the approved version, full source
commit and archive SHA-256 from the independent build review. Obtain the
publisher ID from the authenticated public key held under separate
custody. It is the SHA-256 of the DER SubjectPublicKeyInfo. Use lowercase
hexadecimal values with 40 digits for the commit and 64 for each digest.
Keep the reviewed compatibility declaration and toolchain unchanged.

```sh
release-build --repository "$checkout" --version "$version" \
  --output "$new_private_output" --signing-key-file "$protected_key_path" \
  --compat "$reviewed_compat_path" \
  --expected-source-commit "${reviewed_commit:?missing commit}" \
  --expected-archive-sha256 "${reviewed_archive:?missing archive digest}" \
  --expected-key-id "${publisher_id:?missing publisher ID}"
```

Supply the three expected values together. The producer compares the
clean checkout and archive before loading the private key. It checks
the publisher ID before signing. Stop on a mismatch and reconcile the
reviewed inputs. Never replace them with values from the failed build.
The version remains an explicit operator input. Independently verify the
signed manifest, archive and companion against the intended release
before distribution.

Omitting all three flags retains the original build behavior. The repeated
CI build exercises the flags using a disposable key and the first build
in the same job. That rehearsal establishes neither independent approval
nor production key custody.

## Verify a reviewed candidate

Use the authenticated CLI and publisher public key on the verification
host. Obtain the full commit and archive SHA-256 from the independent
review. Copying these values from the downloaded manifest would defeat
the comparison. A publisher can sign more than one build of a version.

```sh
shapebox release verify --manifest "$manifest" --signature "$signature" \
  --archive "$archive" --trusted-key "$publisher_pem" \
  --version "$version" --os linux --arch amd64 \
  --expected-source-commit "${reviewed_commit:?missing commit}" \
  --expected-archive-sha256 "${reviewed_archive:?missing archive digest}"
```

Pass the same pair to `release extract` and retain any required
`--min-security-epoch` floor. A mismatch prevents extraction and receipt
output. Both review flags are optional together for existing callers.
Each must appear once when used. Use 40 lowercase hexadecimal digits for
the commit and 64 for the digest.

With `verify-metadata` the pair constrains the signed manifest. The
archive remains unread and the receipt still says `"archive_verified":false`.
Verify the full archive before distribution.

## Check a node upgrade candidate offline

Use `shapebox release verify-upgrade-candidate` to compare a full release
archive with an independently reviewed target and control-plane catalog.
Authenticate the CLI and publisher public key separately. Obtain the
version, source commit, archive digest and manifest digest from the review.
The manifest digest covers the exact canonical bytes including the final LF.
Use the reviewed control-plane release, schema version and security floor.
Keep the inputs in protected staging without concurrent writers.

```sh
shapebox release verify-upgrade-candidate \
  --manifest "$manifest" --signature "$signature" --archive "$archive" \
  --trusted-key "$publisher_pem" --version "$version" --os linux --arch amd64 \
  --expected-source-commit "$reviewed_commit" \
  --expected-archive-sha256 "$reviewed_archive" \
  --expected-manifest-sha256 "$reviewed_manifest" \
  --cp-release "$cp_release" --cp-schema-version "$cp_schema" \
  --min-security-epoch "$security_floor"
```

The target must match the control-plane release exactly. To also accept its
actual predecessor, add `--previous-release "$previous_release"` from the
same catalog. The predecessor must have strictly lower SemVer precedence.
Each flag may appear once. The schema must be 1–9999 and the explicit floor
0–65535, both in canonical decimal. For positive-epoch qualification, supply
the reviewed positive floor. Zero checks only the baseline. A version 1
compatibility record has epoch zero. A release without a compatibility
record fails even at zero.

The command verifies all signed files and requires a nonempty executable
`bin/node-agent` with mode 0755, preflight digest version 2 and a declared
minimum schema no higher than the supplied schema. Its JSON receipt records
the release, digests, publisher ID, comparison inputs, declared epoch and
minimum schema, and agent size and digest. A failed comparison emits no
receipt. The command performs no extraction and contacts no services.

The [issuer](design/upgrade-issuer-storage.md) must still authenticate the
catalog, check key separation and recheck the live database and host state.
The receipt cannot authorize an upgrade or establish rollback eligibility,
startup behavior or installed-node readiness.
