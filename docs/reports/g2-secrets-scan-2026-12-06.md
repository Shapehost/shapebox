# G2 secrets scan of `main..codex/network-retention-integration` (6 December 2026)

Step 5 of the [G2 plan](g2-main-merge-plan-2026-12-06.md) (§4.3, "Secrets scan of the whole diff,
including history"). **Result: no true positive.** The raw scan reported 2,875 findings across all
passes. Each one was triaged as a content digest or request identifier, a planted test canary, a
public example value, vendored code or prose. None could be a real secret. With the committed
[`.gitleaks.toml`](../../.gitleaks.toml) every pass reports **0** findings. A negative test shows
the allowlist still reports real-looking secrets planted at the allowlisted paths.

This report contains no secret value and no match text. It lists rule IDs, paths, line numbers,
commits and gitleaks fingerprints only. Every pass used `--redact`, and the triage scripts check
that each `Secret` field in the JSON reports reads `REDACTED`. It also names PEM headers without
their dashes, because two quoted headers would themselves match the `private-key` rule in pass D.

## 1. What was scanned

| Item | Value |
|---|---|
| Integration tip scanned | `cfa584ab347e06b2dd109c4c2332b2b216f208c1` (PR #697 merged), tree `8ae8b2201078dba98cf701c9b394c94b2202cb76` |
| Base (`main`) | `b3ae8be2fa4f5954323408b731a929a97212aef8` |
| Range `b3ae8be2..cfa584ab` | 4,790 commits, 1,638 of them merges |
| All history reachable from the tip | 5,306 commits (the range plus `main`'s 516) |
| Merges in the range with a non-empty `--remerge-diff` | 340 (counted with git 2.54 on the Mac) |

The G2 freeze (plan step 4) has not happened yet: no `m5-candidate-*` tag exists. This scan covers
the integration tip at `cfa584ab`. **At freeze, scan the delta `cfa584ab..<candidate>`** with the
same commands and this configuration (§6).

## 2. Tool and environment

- **gitleaks v8.30.1**, image `ghcr.io/gitleaks/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f`
  (tag `v8.30.1`, built 2026-03-21). This meets the plan's minimum of 8.19, and the allowlist
  syntax needs 8.25 or later. The image ships git 2.49.1, which supports `--remerge-diff` (2.36
  or later).
- The image was pulled on the lab host, then run there with `--network none`, without
  `--privileged`, limited to 4 CPU and 4 GB, with `/work` on tmpfs. The plan names the labci
  golang container as the first option. A plain `docker run` of the digest-pinned image is the
  plan's stated alternative, and it needs neither Go nor network access inside the container.
- **Input:** a full bundle `git bundle create g2.bundle g2scan-cfa584ab`, made from a local branch
  that points at the tip. `git bundle verify` reports "The bundle records a complete history". The
  bundle was copied to the lab host (SHA-256 prefix `dbbae2a731bb42cf` checked on both ends) and
  mounted read-only. Inside the container: `git clone --no-checkout /scan/g2.bundle`, then
  `git checkout g2scan-cfa584ab`.

## 3. Commands

Every pass shares these flags:
`gitleaks --no-banner --redact --log-level warn --exit-code 0 -f json`. The final run adds
`--config .gitleaks.toml`.

| Pass | Command (after the common flags) | Covers |
|---|---|---|
| A. range history | `git --log-opts="b3ae8be2..HEAD" -r range.json .` | every commit patch in the range |
| B. full history | `git --log-opts="HEAD" -r full.json .` | every commit reachable from the tip, including `main`'s history |
| C. merge resolutions | `git --log-opts="--merges --remerge-diff b3ae8be2..HEAD" -r remerge.json .` | content that entered only in a merge resolution (`git log -p` shows no patch for merges) |
| D. tree | `dir -r dir.json <git archive of HEAD>` | everything present at the tip |

**Self-test for pass C (run before the real scan):** in a scratch repository, a merge conflict was
resolved by adding a random GitHub-token-shaped canary that existed in neither parent. The plain
history pass (`--log-opts=--all`) reported **0** findings. The `--merges --remerge-diff` pass
reported **1** (`github-pat`). gitleaks therefore parses `--remerge-diff` output, and pass C is
what catches resolution-only content.

## 4. Raw results (no allowlist)

| Pass | Total | `generic-api-key` | `private-key` | `aws-access-token` | Other rules |
|---|---:|---:|---:|---:|---:|
| A. range history | 92 | 90 | 1 | 1 | 0 |
| B. full history | 2,875 | 2,873 | 1 | 1 | 0 |
| C. merge resolutions (`--remerge-diff`) | **0** | 0 | 0 | 0 | 0 |
| D. tree at tip | 2,875 | 2,872 | 2 | 1 | 0 |

Pass B reports 2,783 findings beyond pass A. They sit in 117 commits that are already on `main`
(before 2026-11-15), mostly evidence manifests. Pass D reports `scripts/lab/test_release_n_build.py`,
which passes A and B miss. That match spans several separately added lines, and gitleaks scans
`-U0` diff hunks one at a time. The tree pass covers it.

## 5. Classification

No finding fell in class (b), "could be real". All of them are class (a): not a secret. Each
allowlist entry below is scoped by rule and path. Where possible it is also scoped by value shape
or by line, so a different secret added later to the same file is still reported. Counts are raw
findings per pass (A / B / D). Pass C had none.

### 5.1 Digests and identifiers (allowlist A1, A2)

| Entry | Paths | What it is | A / B / D |
|---|---|---|---:|
| A1 | `docs/reports/evidence/**` (331 files at the tip), `docs/reports/m4-import-admission-recovery-2026-11-14/` | Source manifests that map a path such as `…/auth.go`, `credentials.go`, `0003_auth.sql` or `keysym.js` to its SHA-256 (the rule fires on "auth"/"key"/"password"/"credential" in the path). Build receipts: APK signing-certificate SHA-256/SHA-1/MD5 digests (public) and `keytool` digests. `request_key`, `report_key`, `retirement_key`, `renewal_key`, `fresh_key`, `key`: 128-bit idempotency identifiers that the control plane stores in plain columns (`internal/enrollment`, `node_qualifications.request_key`/`retirement_key`). They authenticate nothing. | 70 / 2,840 / 2,840 |
| A2 | `internal/httpapi/vendor/novnc/provenance.json`, `internal/m3teardown/m5.go` (`ToolKeySHA256`), `internal/httpapi/nodes_integration_test.go` (`rotation_key`), `scripts/lab/test_m5_lab02_release_verify.py`, `scripts/lab/build-android-rootfs.sh` (`key_sha` = digest pin of a public apt signing key) | Pinned SHA-256 digests and hex request identifiers in test fixtures | 9 / 18 / 18 |

The triage re-read every A1 and A2 value from git and checked its shape without printing it. Each
one is exactly 32, 40 or 64 lowercase hex characters, and the allowlist accepts only those shapes
(`regexTarget = "secret"`).

### 5.2 Individually triaged findings (allowlist B1–B5, C1, C2)

Fingerprints are gitleaks' own (`commit:file:rule:line`; tree findings have no commit).

| Entry | Rule | File:line (tip) | Commit(s) that added it (fingerprint) | Why it is not a secret |
|---|---|---|---|---|
| B1 | generic-api-key | `scripts/lab/test_lw9_lab02.py:51` | `ba88bc3d865a47c30ad9a313f8ebb0cf2a06a08c:scripts/lab/test_lw9_lab02.py:generic-api-key:51` | `KEY_ID, SECRET` fixture pair. The ID contains `TEST` and `LW9`, and the secret literally says it is fake and not a real secret |
| B1 | generic-api-key | `scripts/lab/test_m5_lab02_node_unit_restart.py:47` | `828ea2e739a507a1c0da726b405533760e7af107:…:generic-api-key:42` | Planted `SECRET` canary written into fixtures; the test asserts it never reaches output |
| B1 | generic-api-key | `scripts/lab/test_m5_lab02_node_journal.py:40` | `279cc2eddb8f1a1964ea8cd31618447fa532edf9:…:generic-api-key:41` | same |
| B1 | generic-api-key | `scripts/lab/test_m5_parent_capacity.py:36` | `3c686be119cb19d194fe4169773138b36d3cf2f8:…:generic-api-key:36` | same |
| B1 | generic-api-key | `scripts/lab/test_m5_lab02_disk_survey.py:32` | `3c67c0cdadf4673059f6fb276e6daab7993af577:…:generic-api-key:32` | same (`assertNotIn(SECRET, out)`) |
| B1 | generic-api-key | `scripts/lab/test_m5_lab02_observe.py:61` | `4907101b071e41bdde045d870d5775d52cf18c06:…:generic-api-key:46` | same |
| B2 | generic-api-key | `scripts/lab/test_m5_lab02_purge.py:684` | `3408a7d8f913306fb637b36d80637a01f16512ac:…:generic-api-key:373` | Dictionary of credential **file names** (`admin.password`, `m5-forward-key`, …) with placeholder contents such as `'PRIVATE KEY'` |
| B2 | generic-api-key | `scripts/lab/test_m3_lab02_fresh.py:949` | `a3862c907e10e3adf2b982a4aed4ef45a52de63a:…:generic-api-key:944` | List of credential file names that the test expects to be removed |
| B3 | aws-access-token | `internal/snapshotstore/contract_env_unit_test.go:22` | `5a940e061ded204b0f25c1c22ae67cf6e860794f:…:aws-access-token:21` | AWS-shaped planted sentinel (`testAccess`). It is **not** the AWS documentation key. It spells `CONTRACT` and `SENTINEL`, next to `testSecret`/`testToken` sentinels, and is used only to prove redaction |
| B4 | private-key | `cmd/vmctl/execution_key_test.go:62` | `6320d616b29123570b6e38062152e6e26ba810c8:…:private-key:62` | Two PEM `BEGIN PRIVATE KEY` header literals in Go test code. The rule matched lazily across 94 lines of code between them. The longest base64-alphabet run in the match is 53 characters (an identifier). No key material |
| B4 | private-key | `scripts/lab/test_release_n_build.py:272` | tree only | Header-only PEM `BEGIN PRIVATE KEY` fixtures (bytes literals ending in a newline) for a "private key in output" refusal test. Longest base64-alphabet run: 9 characters |
| B5 | generic-api-key | `internal/httpapi/authz_matrix_integration_test.go:499` | `ae69ff2385785ccef4330f80cc00938400159135:…:generic-api-key:332` | `Sec-WebSocket-Key`: the RFC 6455 §1.3 sample nonce, confirmed by exact comparison |
| B5 | generic-api-key | `internal/userclient/android_test.go:79`, `:132` | `c9cea309505b7fc90bcbdff80a81db9f98087693:…:generic-api-key:65`, `:106` | Android action `Key` placeholder: 16 ascending hex characters |
| C1 | generic-api-key | `internal/httpapi/vendor/xterm.js:1` (×2 at the tip, ×3 in history) | `fe6647bd32010788ad7f874e8c1892c151a821fa` (on `main`) | Vendored minified xterm.js; identifiers such as `SequencerByKey`, `FourKeyMap` |
| C2 | generic-api-key | `docs/reports/m3-private-preview-authority-2026-11-14.md:48` | `3bb4982cf0500af57851fea26f16a034b23c0d05` (on `main`) | Prose: "… access, word/word denial" |

These findings are the ones the plan's 6 December pattern pre-scan expected. Two of its nine files
(`internal/resiliencedrill/record_test.go`, `scripts/lab/test_lw12_dr_payloads.py`) raise no gitleaks
finding. Their markers do not match any default rule.

## 6. Allowlist and checks on it

[`.gitleaks.toml`](../../.gitleaks.toml) keeps every default rule (`[extend] useDefault = true`),
adds one rule (`private-key-body`, see below) and adds ten `[[allowlists]]` (A1, A2, B1–B5, C1,
C2, D1). Each entry carries a comment with its justification. Its SHA-256 prefix at the final run
was `bc42e18a1acb6ce3`.

- **Final run with the allowlist:** passes A, B, C and D each report **0** findings, including the
  `private-key-body` rule. The commits of this report's own PR (`cfa584ab..` PR head, history and
  `--remerge-diff`) and a tree scan of the PR head also report 0.
- **D1:** the first commit of this report (`d09604802bcff4771dcbaa6995dd745d942912ae`) quoted two
  PEM private-key header strings in its prose, and the `private-key` rule matched across them. D1
  allows only that commit, that file and that rule. Later revisions name the headers without
  dashes.
- **Negative test (first version, prefix `d309dc711e676610`):** in a scratch repository, eight
  random fake secrets were planted at allowlisted paths, each in a shape that its allowlist entry
  does not cover:
  - a mixed-case `api_key` in `docs/reports/evidence/`
  - a `ghp_` token in `docs/reports/evidence/`
  - a `token = '…'` line in `scripts/lab/test_m5_parent_capacity.py`
  - a random `AKIA…` key in `contract_env_unit_test.go`
  - a 64-column PEM body in `execution_key_test.go`
  - a non-hex `ToolKeySHA256` in `internal/m3teardown/m5.go`
  - an `api_key:` in the C2 report
  - an `api_key` in `internal/httpapi/vendor/xterm.js`

  Both `git` and `dir` mode reported 7 of the 8. Only the xterm.js plant was hidden, because C1 is
  path-wide for that one vendored file.
- **Independent review (rv984) tightened three entries and added one rule.** A second plant test
  (18 random fakes) found shapes that the first version hid:
  - **B1** allowed any value on a `SECRET = '…'` line. A random value assigned to `SECRET` in those
    six files was hidden. B1 now allows only the canary values themselves (`SECRET-MATERIAL-` plus
    4 hex, and the LW9 test key ID), matched on the secret.
  - **B2** allowed every finding on any line that names the forward-key file. A random `api_key`
    added to such a line was hidden. B2 now allows only the forward-key file name as the value.
  - **B4:** the `private-key` rule matches lazily from one PEM `BEGIN … PRIVATE KEY` header to the
    next `KEY` header or footer. A real key pasted between two existing header literals in
    `execution_key_test.go` ends the earlier literal's match at its own header, so that match spans
    code and was allowlisted. The key body then fell in no match at all, and the pasted key also
    re-paired the later literal with a second key at the end of the file. `dir` mode hid both keys.
    No allowlist regex can fix this because the body is in no match. The new `private-key-body`
    rule matches a private-key header directly followed by key material (a base64 run of 40 or
    more characters) and is not allowlisted. B4 now also requires that the match contain no
    base64-alphabet run longer than 56 characters.

  With the final configuration, both `git` and `dir` mode report every plant except two. One is
  the `api_key` in vendored xterm.js (C1). The other is a 64-character lowercase hex value under
  `docs/reports/evidence/`, which A1 accepts by design as a digest-shaped value. That is a known
  limit of A1: a real secret that is exactly 32, 40 or 64 lowercase hex characters and is held
  under a generic key name in recorded evidence would not be reported. A2 has the same limit, but
  only in its five named files. A random LW9-style `AKID…` key ID
  that no default rule matches is outside this scan (§7).
- **C1 pinning:** `internal/httpapi/vendor/manifest.json` records the upstream package, version
  (`@xterm/xterm` 6.0.0) and SHA-256 of every vendored xterm file, and all five match the files at
  the tip. No test enforces the manifest yet, so a change to `xterm.js` must be reviewed as a
  vendor update.
- The plan says to keep the allowlist outside the tree so that the candidate SHA does not change.
  The freeze has not happened yet, so committing `.gitleaks.toml` now (before step 4) does not move
  a frozen SHA. It also lets the delta scan at freeze, and any future CI job, use the same
  reviewed rules.

**Delta at freeze:** if the candidate is not `cfa584ab`, repeat passes A and C with
`--log-opts="cfa584ab..<candidate>"` and
`--log-opts="--merges --remerge-diff cfa584ab..<candidate>"`, and repeat pass D at the candidate,
with `--config .gitleaks.toml`. Pass B is then covered by this report plus the delta.

## 7. What this scan does not cover

- Secrets in a form that no default gitleaks rule matches. Examples: a bare high-entropy string
  with no key-like name next to it, or a password in prose.
- Binary files. gitleaks skips them, and the 13 APK fixtures under
  `internal/androidops/testdata/apk/` are binary.
- Anything that is not in git history: PR comments, CI logs, release assets.
