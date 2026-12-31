# LW1 tooling: release-N build, install tool and migration list

Status: **NOT DRILLED.** Tooling only. Nothing here has run on lab02 or the lab
host, and this page credits no register row. It adds the tools that the
[LW1 runbook](release-n-lab02-install.md) (#766, merged as `f0fda00c`) lists as
gaps or "missing". It does not edit that page, the [M3 fresh cycle](m3-lab02-fresh-cycle.md)
or the [M5 runbook](m5-lab02-installed-transition.md). G3
(`scripts/lab/m5_lab02_install.py`) and every existing pin row stay unchanged.

## Missing markers this branch closes

The LW1 runbook marks these items as gaps. Read them with this note until a later
change to that page updates them:

| LW1 item | Was | Now |
| --- | --- | --- |
| B.1 build and sign | the M3 C.1 recipe, typed by hand with release-N values | `scripts/lab/release_n_build.py` (below), the same recipe as one checked helper |
| B.1 migration list: the three checks (duplicate numbers; gap or count ≠ `Version`; a file not embedded) | `ls`, `uniq -d`, `seq` and `diff` by hand | `scripts/lab/release_n_migrations.py list` |
| **G-N1** release-N install tool | gap | `scripts/lab/release_n_lab02_install.py` and `scripts/lab/release_n_lab02_install/*.sh`, **pins unfilled** |
| **G-N2** its tests and pin rows | gap | `scripts/lab/test_release_n_lab02_install.py`; the rows below, **unfilled**; `scripts/lab/test_release_n_install_pins.py` |
| D.3b, D.3d, F.3 upgrade-check pass conditions | read by eye | the tool's `upgrade-check` step, and `release_n_migrations.py check-report` on the Mac |

The tool still waits for B.1–B.3 (release N, its guest agent and the minimal
candidate) and for the C pin PR. Every mutating step refuses until that PR fills
the pins. D does not start before it merges.

## B.1 helper: `release_n_build.py`

`plan` prints every command in order and creates nothing. `build` runs them. `check`
re-checks an existing release directory without docker. The steps are M3 C.1's,
with the LW1 B.1 values:

1. **Key.** The H-KEY answer must be exactly `disposable-lab`. The only key path
   accepted is `/k/release-signing-test.key`, which is generated inside the
   `--network none` build container by `openssl genpkey -algorithm ed25519` and
   discarded with that container. `custodian`, any other mode and any other path
   (a Mac file, a volume, a custody key) are refused before anything is created.
   The custody key is H-KEY and needs its own reviewed runbook.
2. **Source.** A new 0700 directory `release-n-<REV8>-<DAY>` with a detached
   worktree of `REV`. All 20 merges of "What `REV_N` must contain" are checked,
   and the worktree must be clean.
3. **Migrations.** `release_n_migrations.py` runs before any container. It records
   `migrations.json` and `migrations.txt`, and stops on any of these:
   - a duplicated number, a gap or an unexpected file name;
   - `migrate.go` embeds or `migrationPlan()` entries that differ from the files;
   - a `const Version` other than the file count;
   - a `Version<N>SHA256` constant that differs from its file's SHA-256;
   - a `migrationPlan()` entry whose checksum constant (`Version<N>SHA256`, or the
     bare `SHA256` that `migrate.go` uses for the newest migration) or SQL variable
     is not its own file's. This is what `apply()` checks at start-up, done here
     on the source before any container.
4. **Host verifier.** Build `shapebox` twice and compare with `cmp`. Its build info must name
   `REV`, unmodified, built with go1.27.3.
5. **Container build.** A module volume with network and no key, then a git pack of
   exactly `REV`. One network-less container then:
   - runs `release-build` twice and diffs the outputs;
   - builds `guest-bootstrap` (LW8) and `reboot-inventory-inspect` (LW13), neither
     of which is in the release, twice each and compares each pair;
   - runs the release's `control-plane-recovery upgrade-check` without a
     configuration. This is the offline dry step: it must refuse with
     `invalid control-plane configuration` before it touches any database.
6. **Output.** The tar may hold only the expected names. A private key name, or
   `PRIVATE KEY` bytes or the Ed25519 PKCS#8 DER prefix anywhere in a file, stops
   the run. The two builds must be identical file by file.
   The manifest must name `REV`, the version and all five binaries (including
   `bin/control-plane-recovery`). The unit and sysusers files must match `FORMAT4_UNIT_PINS`.
7. **Verify.** `shapebox release verify` with the host verifier and the public key passes,
   and a wrong version is refused.
8. **Record.** `release-n-build.json` holds every hash: archive, manifest,
   signature, companion, public key, each manifest file, `guest-bootstrap`,
   `reboot-inventory-inspect`, `build.sh`, `src.pack` and the host verifier. It also holds the migration list's
   count and `list_sha256`.

### Disposable Linux verifier

On a Linux AMD64 builder pass `--linux-go /absolute/path/to/go` to
`release_n_build.py` for plan, build and check. Use the same option for
`release_n_extract.py`, Android `plan-v4` and every disposable planner
invocation, including verification after the disk build. The host needs
Go 1.27.3 and OpenSSL with Ed25519 support.
Linux defaults to `/usr/bin/openssl`. The verifier lives at
`tools/shapebox-linux-amd64` and the record pins `linux_amd64_shapebox_sha256`.
Omitting the flag selects the existing Darwin ARM64 profile. Keep the
original stdout digest separately. A profile mismatch stops verification
before executing the CLI.

The optional [Linux rehearsal script](../../scripts/ci/release-lab-linux.sh)
requires the full source revision on a clean GitHub-hosted runner.
No workflow currently invokes it. It compares build output with the
offline recheck, exercises extraction and replays one disposable
builder plan. It starts no guest. A real disk build needs its own
retained and reviewed inputs.

The two M6-S5 script hashes below track the current planning tools only.
The historical candidate and qualification pins remain unchanged.

The real `upgrade-check` needs the installed database, so it runs on lab02 in D.3b
and D.3d. B.4 of the LW1 runbook (H-SLOT = S0) still applies: the LW8 disk run
comes after B and before D. Nothing here changes that order.

## Migration-list assertion: `release_n_migrations.py`

| Subcommand | Input | Refuses |
| --- | --- | --- |
| `list --source SRC` | a source tree | duplicate numbers (naming both files), a gap or a start other than 0001, unexpected names, a `migrate.go` mismatch (embeds, `migrationPlan()`, `const Version`, `Version<N>SHA256`, each plan entry's checksum constant and SQL variable) |
| `check-report --list L --report J --phase before-start\|after-start` | one `upgrade-check` JSON | before: `applied_version` ≠ 0, pending ≠ the list, a non-fresh slow migration; after: applied ≠ embedded, or anything pending or slow; both: `embedded_version` ≠ the count, `prebuild_recommended: true`, a refusal, duplicated numbers |
| `ledger --list L --rows R` | `schema_migrations` rows as `version\|name\|sha256` | duplicates, gaps, unknown (newer) versions, name or checksum drift |

For D.3b, D.3d and F.3 take `migrations.list_sha256` from the independently
reviewed [build record](release-n-format4.md). Pass that value as
`--list-sha256 "$PIN"` to both `check-report` and `ledger`. Require
`list_pin_verified: true`, the expected schema in each original report and
a fully applied ledger at F.3. Keep the report bytes and connection identity
under separate custody. Without a pin, the verifier checks internal
consistency only. The pin authenticates the list, never the source of a report.

The fresh report must identify both tables and all three absent indexes
of migration 80 with the reviewed thresholds and advice. From version
101 it must also identify the outbox table and its absent runtime age index.
The [101 rehearsal](../reports/format4-rebuild-2026-12-14.md#schema-101)
compared actual PostgreSQL reports against the build inventory. Changes to the slow
migration registry require corresponding verifier review. A missing slow
report or an empty table or index list cannot establish freshness.
The [local rehearsal](../reports/local-storage-recovery-2026-12-13.md#managed-roles-and-migrations)
exercised these checks independently of the historical G3 installation tool.
That tool still needs replacement before a live attempt.

The `list` command records expected migrations. Both evidence commands
print the applied list they observed.
`list_sha256` is sha256 over `"<version> <name> <sha256>\n"` for each migration.
The install tool pins the same value as `MIGRATION_LIST_SHA256`.

## Release-N install tool

The tool is derived from G3 and changes only what LW1 C.2 lists:

- the release, candidate and migration pins of release N (all `<pinned at merge>`
  until the C pin PR). Every M5 release (G3's A, A2, A3, A4, A5 and the H.1
  targets B, B2, B3, B4, B5; all are still on lab02), and every M3 and M5
  candidate, are refused;
- `cp-prepare` also installs `bin/control-plane-recovery` (pinned, 0755);
- a new read-only `upgrade-check` step. It runs
  `/opt/agents-cloud/bin/control-plane-recovery upgrade-check --config /etc/agents-cloud/control-plane.json --timeout 30s`
  as `agents-cloud-cp`, the account that owns the database URL file. It checks the
  D.3b pass conditions before `cp-start` and the D.3d conditions after it, against
  `MIGRATION_COUNT` and `MIGRATION_LIST_SHA256`;
- a new read-only `gate` step. `node-plan.sh` and `node-apply.sh` run it after
  the tool hash check and before their first `vmctl` call. It refuses unfilled pins,
  an unrecorded or different install shape, a missing `node-prepare` receipt and an
  installed `vmctl` other than release N's. With `--before apply` it also runs
  `plan-review`. The payloads use G3's paths (`/opt/agents-cloud/bin/vmctl`,
  `/etc/agents-cloud-input`), and `plan-review` and `apply-verify` run only after
  `vmctl` has written or applied the plan. Without the gate, an M5 `vmctl` and plan
  left on lab02 could be planned or applied under this tool while its pins are
  unfilled;
- its own state, CA, forwarding account and tool directory names
  (`release-n-install-<TOOL8>-<DAY>`, `ac-rn-forward`), so nothing collides with
  M5 leftovers.

### H-N2: flags with M5 defaults

H-N2 is not answered yet. The merged LW1 runbook makes it the coordinator's
decision, to be recorded in the C pin PR ("Who answers H-N2"), and no answer is
recorded. The three answers this tool implements are therefore **explicit flags,
each defaulting to G3's (M5) behaviour**. The C pin PR sets them from the recorded
answer. The payloads take them as optional `ENABLE_SERVICE`, `DATA_SHAPE` and
`REBOOT_RECOVERY`:

| H-N2 | Flag | Default (G3) | Opt-in |
| --- | --- | --- | --- |
| (1) services at boot | `--enable-service` | not enabled | `installer.enable_service: true`; the plan's boot action, the apply result and the replay must show both units `enabled`. Requires `data-xfs` |
| (2) data dir and mount persistence | `--data-shape` | `lab-image` (G3's loop XFS, not persistent; `data-fs` step) | `data-xfs`: installer `data_dir` is lab02's data XFS `/var/lib/agents-cloud` itself (the M3 shape), runtime and workspace at `/var/lib/agents-cloud/release-n-runtime/workspace`, images used in place from the pinned candidate; every step re-checks one `/etc/fstab` xfs entry at boot (no `noauto`, no `ro`), the mount and reflink; `data-fs` is refused |
| (3) reboot-recovery config | `--reboot-recovery` | absent; `plan-review` refuses it | `reboot_recovery: {state_directory: /var/lib/agents-cloud-recovery-registry, allowed_parents: [<runtime dir>]}`; `node-prepare` creates the registry root:61002 0700 and empty; `plan-review` requires it, its plan record and its action; `apply-verify` checks helper.json's `state_directory_identity` against the directory |

The first mutating step writes the shape to the root 0400 file
`/var/lib/agents-cloud-release-n-install/shape.json`. Every later step refuses
different flags. Without the flags, the tool behaves like G3 for these three items.

The tool does **not** implement:

- H-N2 (4): a desktop template and its candidate pins;
- the capacity re-derivation for LW2–LW13. The tool keeps G3's chain capacity,
  and C.1 says the delegate does not choose a new one;
- the smoke-profile `qualification_allow_probe_retry` key.

Each one needs the H-N2 answer and a reviewed change.

### Pins of the release-N install files

Filled by the C pin PR's follow-up pins PR, from the merge of the PR that
pins release N (`scripts/lab/test_release_n_install_pins.py`). While its
`AWAITING` is true, every row below is `<pinned at merge>` and the tool's
release pins are unfilled, so every mutating step refuses:

| File | SHA-256 |
| --- | --- |
| `scripts/lab/release_n_lab02_install.py` (G-N1) | `<pinned at merge>` |
| `scripts/lab/release_n_lab02_install/install-stage.sh` (G-N1) | `<pinned at merge>` |
| `scripts/lab/release_n_lab02_install/install-seal.sh` (G-N1) | `<pinned at merge>` |
| `scripts/lab/release_n_lab02_install/install-tool.sh` (G-N1) | `<pinned at merge>` |
| `scripts/lab/release_n_lab02_install/node-plan.sh` (G-N1) | `<pinned at merge>` |
| `scripts/lab/release_n_lab02_install/node-apply.sh` (G-N1) | `<pinned at merge>` |
| `scripts/lab/test_release_n_lab02_install.py` (G-N1) | `<pinned at merge>` |

The pin test also checks consistency with the existing pins, without changing them:
- the unit and sysusers pins of the new tool, G3 and `release_n_build.py` are
  equal;
- G3 and its five payloads still equal their M5 pin rows;
- the forbidden lists cover G3's release and candidates, and every M5 release
  dir (`release-m3-<rev8>-<day>`) that the M5 runbook names;
- the payload directory holds exactly the listed payloads;
- G3's own test stays at its M5 pin, and fails only on the allow-listed source
  drift, which holds one entry since the on-host rename (next section).

### G3's own test on this base

`scripts/lab/test_m5_lab02_install.py` (G3) is pinned at `dfa26a42…` in the M5
runbook's pins table. REV_S4 step 6b (#799, merged `254175f3`) re-pinned it for
release A4, together with the tool (`784d3044…`). The test reads Go source text
from the tree it runs in. On the base it runs 74 tests and none fail.
`test_release_n_install_pins.py` pins both values, so each M5 re-pin of G3 shows
up here and needs a release-N follow-up. That follow-up adds the new M5 pair (for
REV_S5: A5 and B5) to `FORBIDDEN_RELEASE_VERSIONS`, takes the new pins, and
re-checks the allow-list. The pin test fails until it does: on G3's new
`RELEASE_VERSION`, and on any new release dir in the M5 runbook.

The allow-list `G3_SOURCE_DRIFT` covers a source spelling that a later merge
changed without changing behaviour, while the test file stays at its pin.
Changing the file would move a frozen M5 row. The pin test checks that the test
file is still at its pin, that each frozen spelling is gone and the new one is
present. Under Python 3.11 or later, it also checks that the G3 suite fails on
exactly the allow-listed names. A new failure, or a source that moves again,
stops the pin test.

The allow-list holds one entry since the on-host rename (rename slice R8,
[rename plan](../design/rename-shapebox.md) §6):
`ConfigTests.test_services_config_fields_exist_in_strict_go_config`. G3's test
expects `const releaseRoot = "/opt/agents-cloud-services"` in
`internal/serviceinstall/plan.go`, and the tree now says `/opt/shapebox-services`.
G3's installs are torn down and the rename release is a fresh reinstall, so the
drift is allowed, not fixed. The unit pin cross-check no longer reads the two
packaging files from the tree, where R8 renamed them. It reads them at G3's pin
commit (`G3_PIN_COMMIT`, #909's merge `160d0404`) with `git show`, so it needs the
repository's history and fails without it.

The pinned M3 test `scripts/lab/test_m3_lab02_install.py` has no such allow-list
and is not run by this pin test or by CI. Since R8 one of its 50 tests errors by
design (`NodeTests.test_pins_are_the_fresh_cycle_inputs` opens the pre-rename
control-plane unit file under `packaging/systemd/` by name). The file stays at
its pin; run it at its pinned commit.

Before R8 the allow-list was empty. The A2 pin (`43dc5494…`, under which #771 added
this check) failed two tests. #587 renamed the observer argument in
`internal/localhelper/server.go` (R6, [REV_S review](m5-rev-s-review.md) E8).
#657 (`67abea4d`) moved `!evidence.NetworkRebind` in
`internal/machines/checkpoint_network.go` into
`qualificationRebindProof`/`sessionRebindProof`. Since REV_S3 step 6b (#623:
`22e108b2` for the observer, `9869f64f` for the rebind guard), G3's test binds
both spellings.

## Opt-in Android steps (M6-S5)

`scripts/lab/release_n_android.py` adds the Android candidate and Android template
that the [M6/M7 exit-gate audit](../reports/m6-m7-exit-gate-audit-2026-11-30.md)
(M6-S5, remaining item 2) found missing from the release-N tooling. The steps are
**opt-in**. LW1 runs without them, and nothing in B, C, D or E calls them.
`release_n_build.py`, the G-N1 install tool, its payloads and tests, the Linux
candidate, `CP_TEMPLATE` and every M5 pin are unchanged. Format 4 registration
preparation reads the node agent from the verified service review. The historical
commands read the G-N1 release pins. Both use the same Firecracker pins and
require a separately reviewed Android pin change.

The managed runtime steps need a host that meets the managed contract
(`scripts/lab/android_managed_contract.py`: 6 vCPU, 20.5 GiB available RAM and
196.4 GiB free). lab02 as sized does not meet it. The host choice is the owner's
([Android host capacity plan](../design/android-host-capacity-plan.md)). The separate
[B.3a candidate build](../reports/android-builder-2026-12-14.md) passed on a
disposable guest. Runtime qualification remains open.

### Review Android disks without expanding them

For an offline Android restore review, both
`release_n_lab02_install_v4.py` and `android_qualification_review.py`
accept `--android-archive /absolute/path/disks.tar.gz` together with
`--android-archive-sha256 "$RETAINED_DIGEST"`. Use an independently
retained SHA-256 from the reviewed transfer. Keep the single-link 0600
archive outside the private fixture and exclude concurrent writers.
Use the same archive and digest for every pass. A review of loose disks
has a different replay digest.

The gzip tar must contain exactly six regular files named `firecracker`,
`jailer`, `kernel`, `initrd`, `rootfs` and `data_disk`. Keep the first four
files in the fixture too. Omit only the two loose disks. The reviewer
authenticates the compressed bytes before decoding, streams each member
against the approved hashes, checks the 4 GiB and 8 GiB disk lengths and
retains the independent manifest, guest profile and release checks.
No disk is extracted. This option applies only to offline evidence.
Installation still requires actual disks on the target. Qualification
still requires a fresh host capture and a matching verifier. Registration
and template commands cannot replay archive reviews.

### Inventory Android inputs before booking hardware

From the reviewed checkout, use the [offline checker](../../scripts/lab/android_build_inputs.py)
to compare the six B.3a inputs and the two-cycle probe APK. Use the
protected B.1 directory after independently verifying its build record.
Keep it free of other writers. The checker reads the guest agent from the
verified archive in `build-a` by default. To check a separately staged
binary instead, add `--guest-agent "$GUEST_AGENT"`.

```sh
python3 -IB scripts/lab/android_build_inputs.py --release-dir "$R" \
  --kernel "$ANDROID_KERNEL" --archive "$REDROID_ARCHIVE" \
  --text-ime "$TEXT_IME" --busybox "$BUSYBOX" --probe "$PROBE_APK"
```

If only the [reviewed acceptance bundle](../reports/android-acceptance-bundle-feb90b5.md)
is available, use Python 3.12 to verify all five members and recover the
original launcher probe. Omit `--out` for a read-only check. For staging,
use a new absolute file in a 0700 directory under a trusted parent without
concurrent writers or symlinks. The tool writes only the APK with mode
0600. It refuses to overwrite a file. Check its digest before use.

```sh
python3 -IB scripts/lab/android_probe_bundle.py --bundle "$ACCEPTANCE_BUNDLE" --out "$PROBE_APK"
```

To check the historical November APKs, point `SAMPLE_DIR` at the sample
build's `build-a` directory and add `--sample-dir "$SAMPLE_DIR"`. The checker
compares `kotlin-durable.apk`, `jni-durable.apk` and `arm-only.apk` against
[sample-set.json](../reports/evidence/android-sample-apks-2026-11-30/sample-set.json).

Omit unavailable inputs for a partial report. Exit 1 indicates missing or
mismatched inputs. Exit 0 means all seven default hashes matched, or all ten
with `--sample-dir`. A match grants no approval to use a host, release or
sample app and provides no evidence of installation.
The [managed driver](android-managed-acceptance.md) refuses the old
durable APKs. Use fresh reviewed builds for L15. The optional archival
comparison cannot verify those replacements.
Check input provenance, build-host
identity, capacity and candidate pins separately. The builder still checks
the installed BusyBox and the guest image on the admitted build host.

On 14 December the local check for the disposable build at `6b365654c`
matched the builder, guest agent, text IME and probe APK. The BusyBox
binary extracted without installation from Ubuntu's
`busybox-static_1.36.1-6ubuntu3.1_amd64.deb` also matched. The package
SHA-256 was `944b2728f53ceb3916cec2c962873c9951e612408099601751db2a0a5d81e0ed`.
The original `6ubuntu3` package gave a different binary. The pinned
Android kernel and ReDroid archive were unavailable for this check, so
the inventory returned 1. No candidate was built.

### Check the Android kernel and ReDroid outputs offline

Before B.3a, compare the checkout with the
[M0 receipt](../reports/evidence/m0-android/candidate-inputs.json). The first
command checks the source commit, tag, base configuration, registry manifest,
image ID and both release-N artifact hashes. The image ID must agree across
the acquisition script, the receipt and the Android profile written by the
rootfs builder. It also compares the [M0 kernel build steps](../reports/android-kernel-recipe-2026-12-14.md) from the tool checks onward. This command reads no build output.

```sh
python3 -IB scripts/lab/android_producer_check.py --pins-only
```

For a retained or independent build, use the directories printed by
[the two producer scripts](../architecture/android-kernel-candidate.md#pipeline-and-resource-limits).
The producers create root-only directories. For an unprivileged check,
copy just the files listed below into private directories readable by the
checker account. Preserve the relative names, including `output/vmlinux`,
and leave the original permissions intact. Use regular files for the copies.

You can check either directory separately by
omitting the other option. The checker reads files locally without root,
network access, extraction or Docker.

```sh
python3 -IB scripts/lab/android_producer_check.py \
  --kernel-dir /ABS/kernel-builds/candidate-XXXXXXXX \
  --redroid-dir /ABS/android-imports/redroid14-XXXXXXXX
```

- The kernel check compares `source-commit.txt`, `compiler.txt`, `base.config`,
  `final.config` and `output/vmlinux`. A compiler or configuration mismatch
  identifies a difference to investigate even when the source commit matches.
- The ReDroid check compares `registry-manifest.json` and the complete
  `redroid14.tar`. A matching manifest alone cannot establish that the Docker
  archive has the pinned serialization. Preserve `skopeo-version.txt` for
  comparison if a new acquisition produces different bytes.
- The copied producer scripts (`build-script.sh` and `acquire-script.sh`) may
  match the recorded or current checkout bytes. Only the script copies have
  this allowance. The checker hashes outputs directly and ignores local
  `SHA256SUMS` files.

Exit 0 covers only the requested checks. Inspect `checked_outputs` for the
directories checked. Exit 1 indicates inconsistent pins, missing files or
different bytes. Preserve the build evidence and resolve any differences
before staging. This check cannot prove the build history, admit a new host
or qualify a kernel. The B.3a checks still apply.

Use the checked `output/vmlinux` and `redroid14.tar` as `ANDROID_KERNEL`
and `REDROID_ARCHIVE` in the [input inventory](#inventory-android-inputs-before-booking-hardware).
The inventory also checks the guest agent, APKs, builder and BusyBox.

### Prepare a disposable Android build guest offline

For a separate **B.3a build only**, use
[the disposable planner](../../scripts/lab/android_disposable_builder.py)
from a trusted checkout on the coordinator. It prepares a private copy of the
rootfs builder and a plan. It never creates or contacts a guest.
The original builder, kernel and archive producers, lab identity list,
`plan-v4`, installation and runtime admission keep their existing host checks.

Use the protected [format 4 build](release-n-format4.md) and independently
retained B.1 stdout digest. Choose a new absolute `BUNDLE` path outside
the checkout and release directory under a private parent with no other
writers. Use the same reviewed checkout, release and verifier profile
for preparation and both verification steps, including the post-build
comparison. The examples below use a Linux AMD64 coordinator. Set
`LINUX_GO` to the absolute path of the trusted Go 1.27.3 executable used
for B.1. For the Darwin ARM64 verifier profile on the Mac, omit
`--linux-go "$LINUX_GO"` throughout. The guest runs its own
`candidate-verify` without any coordinator flags.

Keep a private replay record outside the builder. Record the coordinator
host, checkout revision, UTC build day, absolute `TOOLS` and `BUNDLE` paths,
verifier profile and tool paths. Keep the
[19 release files](release-n-format4.md#relocate-a-linux-amd64-build)
and both bundle files available for replay. Retain the sender inventory,
original build and prepare stdout and their digests separately.
After the build, record the candidate name from the build log and keep its
manifest and receipt with their digests. A fresh B.1 build cannot replace
the original record for an existing candidate, even when both guest agents
match. The [29 December replay](../reports/android-builder-2026-12-29.md#earlier-candidate-replay)
shows how the coordinator rejected the mismatched plan and manifest.

```sh
python3 -IB scripts/lab/android_disposable_builder.py prepare --linux-go "$LINUX_GO" \
  --rev "$REV" --day "$DAY" --tools "$TOOLS" \
  --record-sha256 "$RECORD_SHA256" --directory "$BUNDLE"
```

Keep stdout separately. Review `plan.json` and compare the copy with the
original using `diff -u scripts/lab/build-android-rootfs.sh "$BUNDLE/build-android-disposable.sh"`.
Expect one changed case arm. It replaces both lab identities with
`shapebox-android-builder` and the fresh UUID from stdout, requires KVM
and permits only the persistent build and its worker. Reject any other
difference. Check all six input digests and the fixed guest paths against
the [inventory](#inventory-android-inputs-before-booking-hardware), using
the generated builder digest from stdout for the copy. The inventory
checks the upstream builder. Set `PLAN_SHA256` from the separate stdout
receipt after review. Never derive it from a bundle received for checking.

```sh
python3 -IB scripts/lab/android_disposable_builder.py verify --linux-go "$LINUX_GO" \
  --rev "$REV" --day "$DAY" --tools "$TOOLS" \
  --record-sha256 "$RECORD_SHA256" --directory "$BUNDLE" \
  --plan-sha256 "$PLAN_SHA256"
```

Both commands recheck the B.1 release, the pinned upstream script and the
exact generated files. Stop on any failure. A successful check establishes
neither host approval nor readiness to build. Discard failed bundles and
generate a fresh UUID for each new run. Never change an existing VM's
identity or install the copy on the physical parent.

For a Linux build, the operator can independently reconstruct the two
builder files from the original build and prepare stdout. Keep the two
private, single-link files and their SHA-256 values separately from the
transferred bundle. Use a trusted checkout of the same revision and a new
absolute output directory under a private parent. Run the
[handoff check](../../scripts/lab/android_handoff.py) on the operator host.

```bash
set -euo pipefail
python3 -IB scripts/lab/android_handoff.py --rev "$REV" --record "$RECORD" \
  --record-sha256 "$RECORD_SHA256" --receipt "$PREPARE_STDOUT" \
  --receipt-sha256 "$PREPARE_SHA256" --out "$REPRODUCED"
for file in plan.json build-android-disposable.sh; do
  cmp "$BUNDLE/$file" "$REPRODUCED/$file"
done
```

This checks metadata only. The Linux coordinator still has to recheck
the retained release, verify the plan and compare the candidate after
the build. Keep the original UUID for this one guest only.

Export the release guest agent on the coordinator. Set `GUEST_AGENT` to
a new absolute file path outside the release directory and bundle. Use
an existing parent owned by the current user with mode 0700. Keep the
path free of symlinks and concurrent writers.

```sh
python3 -IB scripts/lab/release_n_extract.py --linux-go "$LINUX_GO" \
  --rev "$REV" --day "$DAY" --tools "$TOOLS" \
  --record-sha256 "$RECORD_SHA256" --guest-agent-out "$GUEST_AGENT"
```

Require successful extraction and compare `guest_agent_sha256` in stdout
with the reviewed B.1 `bin/guest-agent` digest and the plan's guest-agent
input. Stage only the verified mode 0600 export for that input.

For later restore qualification, use the same checked release directory
as `R` and a new private output path `INITRD` outside the bundle. On
Linux with GNU cpio, compare the emitted bootstrap digest with
`guest_bootstrap_sha256` in the independently verified build record.
Keep the initrd digest separately for the installed comparison.

```bash
set -euo pipefail
python3 -IB scripts/lab/build-guest-initramfs.py "$R/guest-bootstrap" "$INITRD"
cpio -it --quiet <"$INITRD" | cmp - <(printf '%s\n' dev proc newroot init)
cpio -i --quiet --to-stdout init <"$INITRD" | cmp - "$R/guest-bootstrap"
sha256sum "$INITRD"
```

The initrd belongs to the qualifying node. Keep it out of the six
B.3a guest build inputs.

Before any separately authorized build, confirm the pinned kernel and
archive and their provenance. Use only a new isolated Ubuntu 24.04 x86-64
KVM guest with that exact hostname and SMBIOS UUID, a dedicated
`/var/lib/agents-cloud` mount, 24 GiB free after staging and 6 GiB available
RAM. The build downloads Ubuntu and package inputs and requires the original
builder's tools and trusted keyrings. Only the
original lab guests can run the checked-in kernel and archive producers.
A fresh guest cannot substitute different bytes or establish provenance.

### Check the staged disposable build guest

After separate host approval, stage regular, root-owned, single-link files
on the new guest. Keep the checkout, all inputs and their parent directories
free of concurrent writers, symlinks and group or other write access. Use
a fresh dedicated writable data filesystem that allows execution. Stage
only the following files, preserving the verified bytes.

| Guest path | Source |
| --- | --- |
| `/root/android-build/plan.json` | Reviewed plan from the coordinator |
| `/root/android-build/build-android-disposable.sh` | Copy from the same verified bundle |
| `/root/android-build/guest-agent` | Verified B.1 `GUEST_AGENT` export |
| `/root/android-build/redroid14.tar` | Verified ReDroid archive |
| `/root/android-build/android-text-ime.apk` | Pinned text IME |
| `/var/lib/agents-cloud/artifacts/vmlinux-6.1.167-android-nft-candidate` | Verified Android kernel |
| `/usr/bin/busybox` | Pinned executable from the guest's trusted package |

Keep the checkout outside both staging and data directories. Do not copy
release signing keys or credentials. The read-only
[guest check](../../scripts/lab/android_disposable_admit.py) requires exactly
the five staging files. The data volume may also contain `lost+found`.
Stop if either directory contains any other state. Never remove existing
files to make this check pass.

From the same trusted checkout on the guest as root, set `PLAN_SHA256`
from the separately retained coordinator receipt over a trusted channel. Run the
following check before authorizing a build.

```sh
PATH=/usr/sbin:/usr/bin python3 -IB scripts/lab/android_disposable_admit.py \
  --plan-sha256 "$PLAN_SHA256"
```

This compares the reviewed plan, generated builder, all six input hashes,
guest identity, OS, required tools, data mount and available resources.
Retain stdout with the coordinator receipt. It records the boot ID and observed
headroom. It cannot verify artifact provenance, reserve capacity, prove
isolation, confirm download availability or approve building. The guest
relies on the coordinator's release verification. Stop on any failure, change of
boot or change of inputs. Use only a newly prepared plan containing this
check. Old plans will fail verification.

For the approved build, set the same `PLAN_SHA256` in a clean root Bash
process and run the reviewed `build_commands` in order in that shell.
They repeat the check before invoking the builder. Stop on any failure.
Review the output and set `ANDROID_IMAGE_DIR` as described below before
running the separate `candidate_check`. It hashes the listed files and
checks the standalone guest agent against B.1. Before removing the guest,
complete two independent checks and stop on any mismatch.

1. Compare the `build-script.sh` row in the verified `SHA256SUMS` with
   `builder_sha256` from the separately retained `prepare` stdout. Each
   disposable UUID changes the script digest. The candidate check verifies
   the copy against its manifest without consulting the reviewed plan.
2. Read `/usr/local/bin/guest-agent` back from the verified `root.ext4`
   read-only and compare its SHA-256 with the selected B.1 release's
   `bin/guest-agent` pin. The candidate check hashes the disk as a whole
   and never opens its filesystem.

For the first check, retain the exact `candidate-verify` stdout including
the final newline. Copy it and the verified manifest into two private,
single-link regular files with mode 0600 on the coordinator outside the bundle.
Set `CANDIDATE_RECEIPT` and `MANIFEST` to their respective absolute paths.
Set `CANDIDATE_NAME` from the directory basename recorded independently
when the build finished and `MANIFEST_SHA256` from `pins.SHA256SUMS` in
the separate verification output. Use the original release and bundle variables.

```sh
python3 -IB scripts/lab/android_disposable_builder.py verify --linux-go "$LINUX_GO" \
  --rev "$REV" --day "$DAY" --tools "$TOOLS" \
  --record-sha256 "$RECORD_SHA256" --directory "$BUNDLE" \
  --plan-sha256 "$PLAN_SHA256" --candidate-manifest "$MANIFEST" \
  --candidate-manifest-sha256 "$MANIFEST_SHA256" \
  --candidate-receipt "$CANDIDATE_RECEIPT" --candidate-name "$CANDIDATE_NAME"
```

Compare `candidate_receipt_sha256` and `candidate_manifest_sha256` against
the two retained files. The result must still say `qualified: false`.
This offline comparison reconstructs the exact B.3a output from the
reviewed manifest, candidate name, release agent and kernel pin. It
cannot establish who produced the receipt or verify disk contents.
Older manifest-only checks omit the receipt digest.

After both comparisons, a separate [disposable first boot](android-disposable-first-boot.md)
can exercise startup and shutdown before scheduling managed qualification.
It uses new writable clones and earns zero managed cycles.

For the second check, keep the image unmounted and free of writers on
the disposable build guest. Use a trusted Linux build guest with
a complete view of loop devices and the distribution's e2fsprogs.
Set `ROOT_SHA256` from the verified `root.ext4` pin and `AGENT_SHA256`
from the independent B.1 release. Run as the disk owner.

```bash
python3 -IB scripts/lab/android_agent_readback.py \
  --root "${ANDROID_IMAGE_DIR:?}/root.ext4" \
  --root-sha256 "${ROOT_SHA256:?}" --agent-sha256 "${AGENT_SHA256:?}"
```

Require exit zero, both input digests in the output and `qualified: false`.
The reader hashes the 4 GiB disk before using read-only `debugfs` to
stream `/usr/local/bin/guest-agent` through the same file descriptor.
It checks disk identity and loop attachments before and after readback.
Any diagnostic beyond the version banner stops the check. Keep other
writers excluded even when both observations agree.

Retain both comparisons, the receipt, build log and verified candidate
evidence for the separate pin review. Preserve all required artifacts
before removing only the new guest and its disposable files.
No installation, enrollment, policy
registration, Android boot or managed acceptance follows from this plan.

### Build and registration

Use the [format 4 preparation](#prepare-format-4-android-registration-offline)
below for current releases. The older `specs` and `template` commands use
historical release inputs.

On the build VM, run `unset ANDROID_IMAGE_DIR` before starting
`build-android-rootfs.sh --persistent-android`. Wait for a successful exit
and the builder's final line, shown here with its path variable.

```text
Candidate images prepared at $run; no containers started or images promoted.
```

Set `ANDROID_IMAGE_DIR` to the full absolute directory printed in place of
`$run` under `/var/lib/agents-cloud/android-images/`. Copy the exact new
`candidate-` directory name without wildcards. The printed verification
command requires this variable.

For historical E.3a, `specs --day DAY` passes the same `YYYYMMDD` value to
`template --day DAY`. The registration command substitutes those eight
digits for `DAY` in the request ID `rn-android-DAY-template`.

| Step | Where | Subcommand | Writes | Refuses |
| --- | --- | --- | --- | --- |
| B.3a plan | Mac | [`plan-v4` with the reviewed B.1 inputs](../reports/m6-android-plan-2026-12-14.md#reproduce-the-plan) | nothing | an unverified release, an unlisted build host or a noncanonical input path. The historical `plan` accepts older records only. |
| B.3a build | build VM, root | the printed commands: hostname, then six `sha256sum` checks (builder `a1064844…`, kernel `19d685f5…`, release N's guest agent, ReDroid archive `caf4bce4…`, text IME `c2b9ade7…`, BusyBox `dbac288c…`), then `build-android-rootfs.sh --persistent-android` | a new `/var/lib/agents-cloud/android-images/candidate-*` | (the builder's own checks: 24 GiB free, 6 GiB available RAM, lab identity) |
| B.3a verify | build VM, root | `candidate-verify --image-dir "$ANDROID_IMAGE_DIR" --guest-agent-sha256 AGENT` | nothing | everything `android_persistent_acceptance.validate_candidate` refuses; a candidate outside the image base or one built before release N (`candidate-328cMHLe`); no BusyBox row (managed Android requires all 14 manifest rows, including BusyBox); a guest agent other than release N's |
| Android pin PR | no lab | sets `ANDROID_RECORD_SHA` to the verified B.1 record digest and fills `ANDROID_CANDIDATE_NAME`, `ANDROID_CANDIDATE_PINS` (`root.ext4`, `data.ext4`, `SHA256SUMS`, `android-profile.json`) from the verify output and `ANDROID_INITRD_SHA` from the qualifying node (required SHA-256 for managed format 4 restore), then the rows below | — | — |
| Historical E.3a specs | Mac | `specs --out DIR --cycles 2\|100 --day DAY --android-node N --android-project P --nodes F` (`F`: the complete `shapebox user nodes` output of the same CP, after the Android node enrolls), then either `--linux-node L --linux-project Q` (the CP also serves install A's Linux node) or `--standalone-install` (a separate release-N install for Android only) | a new 0700 `DIR` with `artifact-policy.json`, `node-capacity.json`, `project-quota.json` (0600), and the three `shapebox user …` commands | any release-N or Android pin unfilled; neither or both of the two forms; the Android node equal to the Linux node, or the Android project equal to the LW project; a node listing that is paged, or where the Android node is not in `lab-android`, or (shared CP) the Linux node is absent or in `lab-android`, or (`--standalone-install`) any node is outside `lab-android`; cycles other than 2 or 100; an existing or relative `DIR` |
| Historical E.3a template | Mac | `template --day DAY --policy-receipt F --out DIR` | `DIR/android-template.json` | unfilled pins; a receipt whose pool, artifacts, `manifest_sha256` (recomputed in Go field order), ID or revocation differ from the pinned Android policy |
| E.3a check | Mac | `check-templates --templates F --policy-id ID` | nothing | operator discovery without exactly one `release-n-android` template bound to that policy in pool `lab-android`; another shape; any `network_mode`; no Android block; `raw_adb` true; ADB exposure other than guest loopback; `runtime_acceptance` other than `pending` |

The specifications are the M3 D.7 four, sized from the managed contract:

- **Artifact policy.** Pool `lab-android`. Release N's `bin/node-agent` is the
  helper. Firecracker and jailer use the G-N1 pins. The kernel is the Android
  kernel `19d685f5…` (`hostruntime.AndroidKernelSHA256`). The root and data disks
  are the Android candidate's. Managed format 4 restore requires
  a pinned initrd. Only historical non-restore registration permits omission.
- **Node capacity.** `runtime_capacity` of the contract for the chosen cycle
  count (4 vCPU, 12,288 MiB), with `maintenance: false`.
- **Project quota.** Pool `lab-android`, with the contract's `project_quota`
  (2 machines).
- **Template.** `release-n-android`, with the Android runtime shape
  (`7043f47f…`) and **no `network_mode`**. The template is therefore
  `isolated_no_nic`, which `bind_profile` and the observer require.

Two rules keep the Linux path intact:

- **Separate node and project.** The CP stores one capacity row per node and one
  quota row (one pool) per project. Android values written to lab02's node or to
  the LW project would replace the Linux values (`internal/machines/store.go`
  upserts both). `specs` refuses either. It also checks the node IDs against the
  CP's own `shapebox user nodes` listing, not only the typed IDs. The Android node
  must be in `lab-android`. On a shared CP, the Linux node must be on it and
  outside `lab-android`. With `--standalone-install`, no node may be outside
  `lab-android`, which shows that the CP is not install A's. On a shared CP, the
  project rule still rests on the typed LW project ID.
- **Separate pool.** The Android node enrolls with
  `shapebox user enrollment-ticket --pool lab-android`. Discovery then never shows
  the Linux template in the Android project, or the Android template in the LW
  project. A node serves only templates whose policy equals its qualified
  artifacts, so the Linux node can never be placed for Android.

Promotion is not part of these steps. `check-templates` requires
`runtime_acceptance: "pending"`. The reviewed path that changes it is proposed in
the [capacity plan](../design/android-host-capacity-plan.md#template-promotion-design).

### Prepare format 4 Android registration offline

**Require a current qualification before registration.** These offline
commands only prepare private files for review. Check the installed initrd
against the reviewed pin and the current node receipt on the same boot.
The managed restore path refuses an empty initrd pin. The
[two-cycle pilot](../reports/android-qualification-amd-2026-12-29.md)
confers no authority to reuse a reservation, receipt or template.

Use the complete [format 4 review](release-n-format4.md) with Android service
inputs, a verified service plan and the required cycle count (2 or 100).
Retain its approval and replay digests independently. Use the same trusted
checkout, release, verifier, OpenSSL selection and fixture. Set `META` to a
protected 0700 directory named exactly after the pinned candidate. Copy the
original B.3a `SHA256SUMS` and `android-profile.json` into it, both 0600.
Use independent copies of both files in the [qualification fixture](release-n-format4.md#managed-android-service-inputs).
The approval's `candidate_manifest_sha256` must match the published
`SHA256SUMS` pin, including the original order of the rows.
Keep the profile's trailing newline. The manifest authenticates the raw file.
The boot profile uses the digest of the canonical JSON without that newline.

For a separate Android installation, use the complete operator node listing
from that control plane as `NODES`. For a shared control plane replace
`--standalone-install` with `--linux-node "$LINUX_NODE" --linux-project "$LW_PROJECT"`.
Use private 0600 inputs, fresh absolute output directories and a trusted
parent with no concurrent writers. In Bash, using the default OpenSSL path,
prepare the policy, capacity and quota together. Initialize the array once.

```bash
umask 077
review=(--fixture "$FIXTURE" --approval-sha256 "$APPROVAL_SHA256"
        --replay-sha256 "$REVIEW_SHA256" --tools "$TOOLS"
        --plan-verifier "$PLAN_VERIFIER" --candidate-metadata "$META")
```

For a Linux AMD64
release, append `review+=(--linux-go "$LINUX_GO")` after defining the
array and before invoking either command. Use the same trusted Go path
as for B.1. Both commands require a separate loose disk review. A
different build record still requires independently reviewed Android pins.

If qualification used the compressed runtime, keep its full service review
digest and the compressed file digest independently. Repeat the service
review with both loose disks on the authorized Linux host. Use the new
loose review digest for `$REVIEW_SHA256`. Append the following arguments to
`review` before either command so both checks reproduce the previous
archive review from the loose plan. Any other difference stops the replay.

```bash
review+=(--prior-archive-sha256 "$RUNTIME_SHA256"
         --prior-archive-review-sha256 "$ARCHIVE_REVIEW_SHA256")
```

```bash
python3 -IB scripts/lab/release_n_android.py specs-v4 "${review[@]}" \
  --nodes "$NODES" --android-node "$ANDROID_NODE" --android-project "$ANDROID_PROJECT" \
  --standalone-install --out "$SPECS"
```

Only with an independently obtained artifact policy receipt from the same
control plane, prepare the template in another new directory.

```bash
python3 -IB scripts/lab/release_n_android.py template-v4 "${review[@]}" \
  --policy-receipt "$POLICY_RECEIPT" --out "$TEMPLATE_DIR"
```

Both commands recheck the full service review, the candidate manifest's guest
agent against the verified release, the pinned Android disks and kernel, and
the initrd. The first binds the node to the reviewed reservation. The second
checks the policy's artifacts, manifest digest, pool, revocation and ID.
Compare the printed review and file digests with retained evidence. The
listing and receipt are offline copies. Check their source and freshness
separately. No output establishes runtime qualification.

### Pins of the release-N Android files (M6-S5)

The [29 December B.3a build](../reports/android-builder-2026-12-29.md)
provided candidate `candidate-HhKzHJPb` and its four file digests.
The [first attempt](../reports/android-qualification-2026-12-29.md)
ended before enrollment. The [replacement node](../reports/android-qualification-amd-2026-12-29.md#qualification)
confirmed the installed initrd and passed the independent smoke comparison.
The [managed pilot](../reports/android-qualification-amd-2026-12-29.md#managed-pilot)
stopped at storage with zero cycles completed. The pins below identify
the reviewed pilot inputs. Keep this candidate on hold. A corrected guest
requires a new release, disk verification and independent pin review.
The format 4 commands require the exact build record for `4328c71c1`,
even when another build shares the guest agent. Historical `specs` and
`template` still refuse while G-N1 pins remain unfilled.

Use the [composition review](../reports/android-qualification-2026-12-26.md#composition-review-for-the-next-two-cycles)
before replacing any pins. Each installation needs a new service plan,
an independent replay, and a current qualification bound to that node,
generation and boot. Template promotion remains on hold.

| File | SHA-256 |
| --- | --- |
| `scripts/lab/release_n_android.py` (M6-S5) | `3a27c23201f65af7f9025fb2d1b7a8dd52dc11b607e2954604e1ab409a38748e` |
| `scripts/lab/test_release_n_android.py` (M6-S5) | `79025c9ab7beb6193d520bb3e422b0f26eef66db14eeda93ece7a30519630194` |

## Tests

From `scripts/lab`:

- `/usr/bin/python3 -I -B test_release_n_migrations.py` (Python 3.9);
- `/usr/bin/python3 -I -B test_release_n_build.py`. With `RELEASE_N_REAL_REPRO=1`
  it also builds `release-build` from HEAD twice, natively with the Mac go1.27.3
  and a throwaway key, and compares every SHA-256;
- `python3.11 -I -B test_release_n_lab02_install.py` (`hashlib.file_digest`, as G3);
- `/usr/bin/python3 -I -B test_release_n_install_pins.py`; under `python3.11 -I -B`
  it also runs G3's suite against the allow-list. It also checks the M6-S5 Android rows;
- `/usr/bin/python3 -I -B test_release_n_android.py` (M6-S5, Python 3.9; no lab).
