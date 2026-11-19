# M3 lab02 fresh cycle, phase C: release built (C.1, rebuilt at 85718976); C.2–C.5 not run

**Superseded build.** The `d8f4c148` release below was superseded by the
[C.1 rebuild at `85718976`](#c1-rebuild) at 10:14 UTC. Do not deliver the
`d8f4c148` build or use its values for P-7.

19 November 2026, 09:08–09:11 UTC. Phase C of
[the fresh-cycle runbook](../runbooks/m3-lab02-fresh-cycle.md).

**Outcome.**

- **C.1 passed on the Mac.** The signed lab release `v0.0.0-lab+m3.d8f4c148`
  was built twice inside one network-less container, and the two builds are
  byte-identical. The Mac `vmctl-darwin` is reproducible.
- **C.2–C.5 were not run.** They need P-5, the teardown applied and observed,
  and the teardown plan was refused (see the
  [teardown report](m3-lab02-fresh-teardown-2026-11-19.md)).
- **No desktop candidate was built.** Nothing in this phase was delivered to
  lab02.
- **The P-7 install-tool pin PR was not drafted.** Its `CANDIDATE`,
  `CANDIDATE_PINS` and `RELEASE_DIR` (the C.2 day) values only exist after
  C.2–C.5. The C.1 values for it are listed [below](#values-for-p-7-from-c1).

Human inputs: see the teardown report (verbatim). H4 is used here. H5 (`50`) is
recorded for P-7.

## REV and merge checks

`REV = d8f4c14864abab672ba06e3a548d8ac3f9b19c30` (H4: the integration tip at
the cycle start, 09:02 UTC, merge of PR #456). The version is
`v0.0.0-lab+m3.d8f4c148`.

`<NODE_LOCK_FIX_MERGE>` is now the merge commit of PR #451: `f2c45c73f92d67c8c6d9ae6fc129b0c11ccff786`,
merged 2026-11-19T06:55:44Z, head `5eb00d4d`. This follows the runbook's
placeholder rule.

```
for m in bf5a3752 19d82574 8e1c13cc 74fb93ca d8d94835 0ef22cd9 f2c45c73…; do git merge-base --is-ancestor "$m" HEAD || echo "MISSING $m"; done
(no output)
git -C "$SRC" status --porcelain --ignored        (no output, before and after)
```

`SRC` = `~/.local/share/agents-cloud-tools/m3-release-d8f4c148-20261119/src`
(a detached worktree at REV, kept for C.3).

## Toolchains

| Where | Version |
| --- | --- |
| Mac (vmctl only) | `go version go1.27.3 darwin/arm64` (toolchain module `golang.org/toolchain@v0.0.1-go1.27.3.darwin-arm64`) |
| Build container | `golang:1.27.3`, image `e519d3b0…`. Its stderr printed `go version go1.27.3 linux/arm64`. OpenSSL from the image |

## Mac vmctl

- Built twice with `go build -trimpath` (`CGO_ENABLED=0`, darwin/arm64). `cmp`
  found the two builds identical.
- `vcs.revision=d8f4c14864abab672ba06e3a548d8ac3f9b19c30`, `vcs.modified=false`.
- `tools/vmctl-darwin`: `64f8d2d5bdab1377789800329b41f51782b1126d259d47cae2fd9f0e9cabdca2`
  (`VMCTL_MAC` for D/E).

## Signed release (one `--network none` container)

1. **Module volume.** `m3-release-d8f4c148-gomod` ran with network and no key:
   `go mod download`, `go list -deps ./cmd/...`, then `go mod verify` →
   `all modules verified`. The volume was removed afterwards.
2. **`src.pack`** (`rev-list --objects --no-walk REV | pack-objects`):
   19,729,439 bytes, sha256 `c1979edaaf4230887f9e034aee7862df51357ea494c6b79c2a3151a4ccc6aa5f`.
3. **`build.sh`**, extracted verbatim from the runbook's heredoc: sha256
   `bdc925e9f0de6555beb4c279c6603434d727e5a729ffcfb2770242a28b3bc885`.
4. **The container** ran `docker run -i --rm --network none --memory 2600m -e REV -e VER -v gomod:ro golang:1.27.3`
   from 09:09:39 to 09:10:39Z (60 s) and printed `build_exit=0`. `out.tar` is
   149,575,680 bytes, sha256 `4f376864…`.

`tar -tvf out.tar` lists only these entries. **No private key is among them**:
the key was generated, used and discarded inside the container.

- `build-a/`, `build-b/`, each holding `.tar.gz`, `.manifest.json`,
  `.manifest.sig` and `.vmctl`;
- `build-a.result.json` and `build-b.result.json`, which differ only in the
  `/out/build-a` vs `/out/build-b` paths;
- `release-signing-test.pub.pem`.

`diff -r build-a build-b` showed no difference. The files of both builds:

| File (`agents-cloud-v0.0.0-lab+m3.d8f4c148-linux-amd64.*`) | SHA-256 (build-a = build-b) |
| --- | --- |
| `tar.gz` (archive, 52,804,858 bytes) | `d3f20aba7879eed050529f5d5260aa89a17050bd10e7a4dfec43401a54ef79de` |
| `manifest.json` | `f5ad720f20dd018e26e21f6639892435c66872ad16798da79568dfe47928c9b8` |
| `manifest.sig` | `ce1300fe76d8b0157e29a2b11a7dec05f56744931ff7741b2023dfd19a644489` |
| `vmctl` (companion) | `62ed4aba5fd16b368ee3b100b97189ef97d263e3d6f6bddbd706a48f5e4773ea` |

### Public key (lab-only disposable test key)

```
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAznESqiSrHXHTXI18rCwAsf9Gnt13szKfy36nF1IRTB8=
-----END PUBLIC KEY-----
```

- `release-signing-test.pub.pem`: sha256 `61bf2f288309df64c7133c8f34117ac93b4e4c358e5bab91726c5a0c8cdfebd4`
  (`KEY_SHA` for C.2).
- Manifest `key_id`: `fd31de51b9ec86891d8da7f11285d3593e77a2126e18bb0bef99298595be98b8`.

This is a **test key**. The result is a lab release, not a production release
(D-03/D-04 stay open).

### Manifest

The manifest header reads:

- `format` 1, `product` `agents-cloud`, `version` `v0.0.0-lab+m3.d8f4c148`;
- **`source_commit` `d8f4c14864abab672ba06e3a548d8ac3f9b19c30` (= REV)**;
- `go_version` `go1.27.3`, linux/amd64.

Its `archive` sha256 equals the archive hash above. The manifest keys match the
runbook's reader.

| Manifest path | SHA-256 |
| --- | --- |
| `THIRD_PARTY_NOTICES` | `b563f7c9068e7327c2277dee4a18124d6a159321734eb29c4be3c6164c43b2e4` |
| `bin/control-plane` | `bfc337acf6b72128bdcac90cc38bfcd1fae841340c005eb5bbb54214797ae8e8` |
| `bin/control-plane-recovery` | `2e1e218fda8939f654a295dedf9da2ada0e63c541da0af91cb754666265f82ec` |
| `bin/guest-agent` | `656c6a33e6c4f8d32b8c7ae075bf440659d4850066487c5fc7839f459fe7f356` |
| `bin/node-agent` | `96fbeac7af490b682fef8dff38a003f6af2ba15de6b007da583f54e766247336` |
| `bin/vmctl` | `62ed4aba5fd16b368ee3b100b97189ef97d263e3d6f6bddbd706a48f5e4773ea` |
| `sbom/control-plane-recovery.spdx.json` | `0b7f5052ea56332fb0ef2515020fb16cd244ff90729511dd0ccf937bea23e0a4` |
| `sbom/control-plane.spdx.json` | `6666c38166f9e7f5181c75bcc9d8a3ee73cd937e28374747171864f8e0a8b563` |
| `sbom/guest-agent.spdx.json` | `55daeeb4e95ceb357e73f8274b1ceb420e9f5fbb8b745a053518d14901de24be` |
| `sbom/node-agent.spdx.json` | `3f45730236a401e426caa4c4d28ed5c5c4ecd0ed90a4d6bd909486c8a5f71a3b` |
| `sbom/vmctl.spdx.json` | `cf75638b42ba02e98a0a4306e02e1ca4fea9a9c5898fedd6df3d5bd3ef64dfda` |
| `share/systemd/agents-cloud-control-plane.service` | `6178afe76a9017ea54b966648e57d1e02f9507173e3bfa128251def59ae8f696` (**= expected `6178afe7…`**) |
| `share/sysusers.d/agents-cloud-control-plane.conf` | `648519acd4569dcfde2e61e528a42a86dcc79a403ded6265831bd3467e33663d` (**= expected `648519ac…`**) |

### Extra check on the Mac (not a runbook step)

The C.1 `vmctl-darwin` ran `release verify` on build-a with the public key:

- `--version v0.0.0-lab+m3.d8f4c148 --os linux --arch amd64` → `"operation":"verify"`
  with the manifest above, exit 0;
- `--version v0.0.0-lab+m3.deadbeef` → `release verify failed: invalid release artifact`, exit 1.

The verification that counts is C.2 on lab02, which has not run.

## C.2–C.5: not run

| Step | Status |
| --- | --- |
| C.2 deliver and verify on lab02 | not run (needs P-5). Inputs ready: `ARCHIVE_SHA d3f20aba…`, `MANIFEST_SHA f5ad720f…`, `SIG_SHA ce1300fe…`, `COMPANION_SHA 62ed4aba…`, `KEY_SHA 61bf2f28…` |
| C.3 stage the desktop builder | not run |
| C.4 admission and the single build | not run. `AGENT_SHA` would be `656c6a33e6c4f8d32b8c7ae075bf440659d4850066487c5fc7839f459fe7f356` |
| C.5 verify the candidate | not run. No candidate exists, and no candidate pins or checks are available |

There are no lab02 evidence directories for C
(`m3-lab02-fresh-20261119/` was not created). No parent before/after was taken
for C.

<a id="values-for-p-7-from-c1"></a>
## Values for P-7 from C.1 (for the later draft)

| P-7 constant | Value |
| --- | --- |
| `RELEASE_VERSION` | `'v0.0.0-lab+m3.d8f4c148'` |
| `RELEASE_ARCHIVE_SHA` | `d3f20aba7879eed050529f5d5260aa89a17050bd10e7a4dfec43401a54ef79de` |
| `GUEST_AGENT_SHA` | `656c6a33e6c4f8d32b8c7ae075bf440659d4850066487c5fc7839f459fe7f356` |
| `RELEASE_PINS` | `bin/control-plane` `bfc337ac…`, `bin/vmctl` `62ed4aba…`, `bin/node-agent` `96fbeac7…`; unit `6178afe7…` and sysusers `648519ac…` unchanged |
| comment above `RELEASE_VERSION` | archive `d3f20aba…`, manifest `f5ad720f…` |
| `RELAY_PROJECT_PERCENT` | `50` (H5) |
| `RELEASE_DIR` | `/opt/agents-cloud-lab/release-m3-d8f4c148-<DAY of C.2>/extracted` (unknown until C.2 runs) |
| `CANDIDATE`, `CANDIDATE_PINS`, docstring candidate | unknown until C.4/C.5 |

These values hold only if H4 stays `d8f4c148`. A different REV, or another
rebuild with a new test key, changes the archive, manifest, signature and key
hashes. The binary hashes stay the same only for the same REV.

## Private evidence (Mac, 0700, never in Git)

`~/.local/share/agents-cloud-tools/m3-release-d8f4c148-20261119/` holds:

- `src/` (the worktree), `src.pack`, `build.sh`, `build.stderr`, `out.tar`;
- `build-a/`, `build-b/` and the result files;
- `release-signing-test.pub.pem`;
- `tools/vmctl-darwin`.

There is no signing key: it never left the build container.

## What this does not establish

- This is one Mac build host and a lab test key.
- Nothing was delivered to or verified on lab02, and no candidate was built.
- The guest agent is verified only as a manifest value, not inside an image.
- Nothing in `docs/implementation-tracker.md` is updated.

<a id="c1-rebuild"></a>

## C.1 rebuild at `85718976` (second window, 10:13–10:15 UTC)

**Outcome:**

- **C.1 passed.** `v0.0.0-lab+m3.85718976` was built twice in one
  `--network none` container, and the two builds are byte-identical.
- **C.2–C.5 were not run again.** They need P-5, and phase B stopped at B.2r
  step 2 (see the [teardown report](m3-lab02-fresh-teardown-2026-11-19.md#rerun-b2r)).
  Nothing was delivered to lab02, and no candidate exists.
- **The P-7 draft was not opened.** The brief requires every constant to be
  filled from the build outputs, and `CANDIDATE`, `CANDIDATE_PINS` and
  `RELEASE_DIR` exist only after C.2–C.5.
- **The earlier `d8f4c148` build is superseded** and must not be delivered.

### REV (H4) and merge checks

`REV = 857189761865eae23ecc9a50c13922cac2c59feb` is the
`codex/network-retention-integration` tip at this window's start (10:10 UTC,
the merge of PR #461). The version is `v0.0.0-lab+m3.85718976`.

`<NODE_LOCK_FIX_MERGE>` is `f2c45c73f92d67c8c6d9ae6fc129b0c11ccff786` (PR #451:
`MERGED`, head `5eb00d4d`, 2026-11-19T06:55:44Z, rechecked with `gh pr view`).
The merge loop covered the runbook's seven merges plus the brief's #456
`d8f4c148`, #457 `c4e409d6` and #460 `fefb1350`:

```
for m in bf5a3752 19d82574 8e1c13cc 74fb93ca d8d94835 0ef22cd9 f2c45c73… d8f4c148 c4e409d6 fefb1350; do git -C "$SRC" merge-base --is-ancestor "$m" HEAD || echo "MISSING $m"; done
(no output)
git -C "$SRC" status --porcelain --ignored        (no output, before and after)
```

`SRC` = `~/.local/share/agents-cloud-tools/m3-release-85718976-20261119/src`, a
detached worktree at REV, kept for C.3.

### Toolchains

These are the same as in the morning window:

- Mac: `go version go1.27.3 darwin/arm64`.
- Container: `golang:1.27.3`, image `e519d3b0…`. Its stderr printed
  `go version go1.27.3 linux/arm64`.

### Mac vmctl

- Two `go build -trimpath` builds (`CGO_ENABLED=0`, darwin/arm64) were
  identical (`cmp`).
- `vcs.revision=857189761865eae23ecc9a50c13922cac2c59feb`, `vcs.modified=false`.
- `tools/vmctl-darwin`: `63b8f17b84cc6a2c45638993a1c41c5bb87f1a4933885e2c17add9aaec7914ff`
  (`VMCTL_MAC` for D/E).

### Signed release

1. **Module volume** `m3-release-85718976-gomod`: `all modules verified`. It was
   removed afterwards.
2. **`src.pack`**: 19,820,645 bytes, sha256
   `e50fd6014bb8674ebe1f77c6ccc1d4918eb09f185097de2c43f2eb4c90f0d87b`.
3. **`build.sh`**, extracted verbatim from the runbook heredoc: sha256
   `bdc925e9f0de6555beb4c279c6603434d727e5a729ffcfb2770242a28b3bc885`. This is
   unchanged from the morning.
4. **The container** ran from 10:14:08 to 10:14:55Z (47 s) and printed
   `build_exit=0`. `out.tar` is 149,606,400 bytes, sha256 `3c650eb6…`.

The listing holds only `build-a/` and `build-b/` (each with `.tar.gz`,
`.manifest.json`, `.manifest.sig` and `.vmctl`), the two result files (they
differ only in the `/out/build-a` vs `/out/build-b` paths) and
`release-signing-test.pub.pem`. **No private key is among them.**
`diff -r build-a build-b`: identical.

| File (`agents-cloud-v0.0.0-lab+m3.85718976-linux-amd64.*`) | SHA-256 (build-a = build-b) |
| --- | --- |
| `tar.gz` (archive, 52,819,197 bytes) | `dd4c5b2a6d730e7dca15eabc1a919cd69e9ef8a434e422b6828175bc7bc16a13` |
| `manifest.json` | `a1a07484a1cc302375e344e058189b090136f205b2ee775be7b7305d807925c3` |
| `manifest.sig` | `cad4b915576dd3c41f396a8fec27c879f4fbbe24ee002cc3e75709af5fe40e32` |
| `vmctl` (companion) | `788aacdb4f466d6da3b91c462408963c08098cc9a4f1c4568ff063a8a39e7b00` |

**Public key** (a new disposable lab-only test key):

```
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAxwZvPYskjuzl18e3I2lw3RxPN1JG6ifIPoCOY8hfGpo=
-----END PUBLIC KEY-----
```

- `release-signing-test.pub.pem`: sha256 `550783d88edfe7df168f3277f566699f92ba2c22ab6ccd165fdf04056f113382`
  (`KEY_SHA` for C.2).
- Manifest `key_id`: `375afb2797315c4852caf895c9255add2eea66449f2b7686618b5f7236a8470d`.

### Manifest

The manifest's keys are `arch`, `archive`, `files`, `format`, `go_version`,
`key_id`, `os`, `product`, `source_commit` and `version`, as the runbook's
reader expects. Its header:

- `version` `v0.0.0-lab+m3.85718976`;
- **`source_commit` `857189761865eae23ecc9a50c13922cac2c59feb` (= REV)**;
- `go_version` `go1.27.3`.

Its `archive` sha256 equals the archive hash above.

| Manifest path | SHA-256 |
| --- | --- |
| `THIRD_PARTY_NOTICES` | `8ece64adcf8ed9fd04fd0ea07dce724c105a32a1ae190ecdaee75e7a0eaf9f51` |
| `bin/control-plane` | `9b0be3d47e4c2891fbaf84a509a862a68c0c3eab0dd3d4975ca41d084cbb464c` |
| `bin/control-plane-recovery` | `2e1e218fda8939f654a295dedf9da2ada0e63c541da0af91cb754666265f82ec` |
| `bin/guest-agent` | `656c6a33e6c4f8d32b8c7ae075bf440659d4850066487c5fc7839f459fe7f356` |
| `bin/node-agent` | `5081e3da6d4b1f6d14555acb74a80a182b10405bd5b9699baf7b1afb76fb449f` |
| `bin/vmctl` | `788aacdb4f466d6da3b91c462408963c08098cc9a4f1c4568ff063a8a39e7b00` |
| `sbom/control-plane-recovery.spdx.json` | `16c53ac428601c917042e8d5fcfdad84440572072c8163ef5532899c81f6c4c1` |
| `sbom/control-plane.spdx.json` | `43efe90008889d4ec680de5970becd182b34d3f9e12370965e39433e3dfc2c41` |
| `sbom/guest-agent.spdx.json` | `4fd093cf043cb203cf4620adf94ebad65da12107391e2c5176b04e2e0306d906` |
| `sbom/node-agent.spdx.json` | `2861d14dcfc8205126b724e13a40d1d2c1c734e46a168dd2c03626af60ca147b` |
| `sbom/vmctl.spdx.json` | `4f61958b1b21d6ee3d624b498528c3a569185b1089923eee48cc6a219508115c` |
| `share/systemd/agents-cloud-control-plane.service` | `6178afe76a9017ea54b966648e57d1e02f9507173e3bfa128251def59ae8f696` (**= expected `6178afe7…`**) |
| `share/sysusers.d/agents-cloud-control-plane.conf` | `648519acd4569dcfde2e61e528a42a86dcc79a403ded6265831bd3467e33663d` (**= expected `648519ac…`**) |

Compared with `d8f4c148`:

- `bin/guest-agent` and `bin/control-plane-recovery` are byte-identical.
- `bin/control-plane`, `bin/node-agent`, `bin/vmctl`, `THIRD_PARTY_NOTICES` and
  every SBOM differ. That is expected: between `d8f4c148` and `85718976`, #457
  (relay late-answer liveness), #459 (multi-generation reboot steps 1–2) and #460
  change `internal/` packages linked into those binaries, and the SBOMs and notices
  carry the source commit.

**Extra Mac check (not a runbook step).** The C.1 `vmctl-darwin release verify`
on build-a with the new public key:

- REV's version: exit 0, `"operation":"verify"`, `source_commit` = REV;
- `v0.0.0-lab+m3.deadbeef`: `release verify failed: invalid release artifact`,
  exit 1.

### C.2–C.5: not run

| Step | Status and inputs ready for it |
| --- | --- |
| C.2 deliver and verify | not run (needs P-5). `REL=85718976`, `ARCHIVE_SHA dd4c5b2a…`, `MANIFEST_SHA a1a07484…`, `SIG_SHA cad4b915…`, `COMPANION_SHA 788aacdb…`, `KEY_SHA 550783d8…` |
| C.3 stage the builder | not run |
| C.4 admission and build | not run. `AGENT_SHA` = `656c6a33e6c4f8d32b8c7ae075bf440659d4850066487c5fc7839f459fe7f356` |
| C.5 verify the candidate | not run |

`m3-lab02-fresh-20261119/` was not created on the Mac. No `release-m3-85718976-*`
or `desktop-build-85718976-*` path exists on lab02.

### Values for P-7 from this C.1 (they replace the `d8f4c148` table above)

| P-7 constant | Value |
| --- | --- |
| `RELEASE_VERSION` | `'v0.0.0-lab+m3.85718976'` |
| `RELEASE_ARCHIVE_SHA` | `dd4c5b2a6d730e7dca15eabc1a919cd69e9ef8a434e422b6828175bc7bc16a13` |
| `GUEST_AGENT_SHA` | `656c6a33e6c4f8d32b8c7ae075bf440659d4850066487c5fc7839f459fe7f356` |
| `RELEASE_PINS` | `bin/control-plane` `9b0be3d4…`, `bin/vmctl` `788aacdb…`, `bin/node-agent` `5081e3da…`; unit `6178afe7…` and sysusers `648519ac…` unchanged |
| comment above `RELEASE_VERSION` | archive `dd4c5b2a…`, manifest `a1a07484…` |
| `RELAY_PROJECT_PERCENT` | `50` (H5) |
| `RELEASE_DIR` | `/opt/agents-cloud-lab/release-m3-85718976-<DAY of C.2>/extracted` (unknown until C.2) |
| `CANDIDATE`, `CANDIDATE_PINS`, docstring candidate | unknown until C.4/C.5 |

These values hold only while this build, with its test key, is the one
delivered.

### Private evidence

`~/.local/share/agents-cloud-tools/m3-release-85718976-20261119/` (0700) holds:

- `src/` (the worktree), `src.pack`, `build.sh`, `build.stderr`, `out.tar`;
- `build-a/`, `build-b/` and the result files;
- `release-signing-test.pub.pem`;
- `tools/vmctl-darwin`;
- the two `verify-*.out` files.

There is no signing key. The `d8f4c148` directory is kept as provenance and is
not to be delivered.

### What this does not establish

- This is one Mac build host and a lab test key.
- Nothing was delivered to or verified on lab02.
- The guest agent is verified only as a manifest value.
- Nothing in `docs/implementation-tracker.md` is updated.
