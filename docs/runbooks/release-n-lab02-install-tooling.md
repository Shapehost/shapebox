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
4. **Mac vmctl.** Built twice and compared with `cmp`; its build info must name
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
   `bin/control-plane-recovery`). The unit and sysusers files must keep G3's pins.
7. **Verify.** `vmctl release verify` with the Mac vmctl and the public key passes,
   and a wrong version is refused.
8. **Record.** `release-n-build.json` holds every hash: archive, manifest,
   signature, companion, public key, each manifest file, `guest-bootstrap`,
   `reboot-inventory-inspect`, `build.sh`, `src.pack` and the Mac vmctl. It also holds the migration list's
   count and `list_sha256`.

The real `upgrade-check` needs the installed database, so it runs on lab02 in D.3b
and D.3d. B.4 of the LW1 runbook (H-SLOT = S0) still applies: the LW8 disk run
comes after B and before D. Nothing here changes that order.

## Migration-list assertion: `release_n_migrations.py`

| Subcommand | Input | Refuses |
| --- | --- | --- |
| `list --source SRC` | a source tree | duplicate numbers (naming both files), a gap or a start other than 0001, unexpected names, a `migrate.go` mismatch (embeds, `migrationPlan()`, `const Version`, `Version<N>SHA256`, each plan entry's checksum constant and SQL variable) |
| `check-report --list L --report J --phase before-start\|after-start` | one `upgrade-check` JSON | before: `applied_version` ≠ 0, pending ≠ the list, a non-fresh slow migration; after: applied ≠ embedded, or anything pending or slow; both: `embedded_version` ≠ the count, `prebuild_recommended: true`, a refusal, duplicated numbers |
| `ledger --list L --rows R` | `schema_migrations` rows as `version\|name\|sha256` | duplicates, gaps, unknown (newer) versions, name or checksum drift |

Each subcommand prints the applied list it saw. That list is the F.3 evidence.
`list_sha256` is sha256 over `"<version> <name> <sha256>\n"` for each migration.
The install tool pins the same value as `MIGRATION_LIST_SHA256`.

## Release-N install tool

The tool is derived from G3 and changes only what LW1 C.2 lists:

- the release, candidate and migration pins of release N (all `<pinned at merge>`
  until the C pin PR). G3's releases A, A2, A3 and A4, and every M3 and M5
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
- the forbidden lists cover G3's release and candidates;
- the payload directory holds exactly the listed payloads;
- G3's own test stays at its M5 pin, and fails only on the allow-listed source
  drift, which is empty today (next section).

### G3's own test on this base

`scripts/lab/test_m5_lab02_install.py` (G3) is pinned at `dfa26a42…` in the M5
runbook's pins table. REV_S4 step 6b (#799, merged `254175f3`) re-pinned it for
release A4, together with the tool (`784d3044…`). The test reads Go source text
from the tree it runs in. On the base it runs 74 tests and none fail.
`test_release_n_install_pins.py` pins both values, so each M5 re-pin of G3 shows
up here and needs a release-N follow-up. That follow-up adds G3's new release to
`FORBIDDEN_RELEASE_VERSIONS`, takes the new pins, and re-checks the allow-list.

The allow-list `G3_SOURCE_DRIFT` covers a source spelling that a later merge
changed without changing behaviour, while the test file stays at its pin.
Changing the file would move a frozen M5 row. The pin test checks that the test
file is still at its pin, that each frozen spelling is gone and the new one is
present. Under Python 3.11 or later, it also checks that the G3 suite fails on
exactly the allow-listed names. A new failure, or a source that moves again,
stops the pin test.

The allow-list is empty today. The A2 pin (`43dc5494…`, under which #771 added
this check) failed two tests. #587 renamed the observer argument in
`internal/localhelper/server.go` (R6, [REV_S review](m5-rev-s-review.md) E8).
#657 (`67abea4d`) moved `!evidence.NetworkRebind` in
`internal/machines/checkpoint_network.go` into
`qualificationRebindProof`/`sessionRebindProof`. Since REV_S3 step 6b
(`9869f64f`, #623), G3's test binds both spellings.

## Tests

From `scripts/lab`:

- `/usr/bin/python3 -I -B test_release_n_migrations.py` (Python 3.9);
- `/usr/bin/python3 -I -B test_release_n_build.py`. With `RELEASE_N_REAL_REPRO=1`
  it also builds `release-build` from HEAD twice, natively with the Mac go1.27.3
  and a throwaway key, and compares every SHA-256;
- `python3.11 -I -B test_release_n_lab02_install.py` (`hashlib.file_digest`, as G3);
- `/usr/bin/python3 -I -B test_release_n_install_pins.py`; under `python3.11 -I -B`
  it also runs G3's suite against the allow-list.
