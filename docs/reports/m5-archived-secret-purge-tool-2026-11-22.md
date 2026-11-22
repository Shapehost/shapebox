# Archived-secret purge tool for the M5 teardowns (M5-H9), 2026-11-22

**Result: source, tests and runbook only. Nothing ran on lab02, and no Mac
file was touched.** M5-H9 = archive, then purge, was decided by the
coordinator on 2026-11-22 under the user's delegation. No M5 purge tool
existed. This change adds one, the M5 counterpart of the M3 H3′ tool (PRs
#481/#486):

- `cmd/lab-m5-purge` and `internal/m5purge` for lab02 (part L);
- `scripts/lab/m5_lab02_purge/`, with `purge-stage.sh`, `purge-run.sh`, the
  read-only `purge-observe.sh`, and `mac-secret-purge.py` for the Mac (part M);
- the runbook section
  [M5-H9: purge of the archived secrets](../runbooks/m5-lab02-installed-transition.md#m5-h9-purge-of-the-archived-secrets),
  which covers part L, part M, the W6 binding checklist and the pin table.

One binary binds the **M-A** abandon teardown (`--teardown m-a`, anchors
`m5-20261120`) now. The same code serves the **W6** success-path teardown
(`--teardown w6`). The W6 binding is pending: plan, apply and all three
payloads refuse it until a pin PR after M.6 fills it in. The binary pin and
the six pin rows are `<pinned at merge>`, and `test_m5_purge_pins.py` has
`AWAITING = True`. Until the pins PR, `purge-stage.sh WHAT=binary` and
`purge-run.sh` refuse.

## Design

### Input: r4's records, bound to the report

The tool reads only the teardown's own records, never the live archive alone.
These are in `<r4 Stage>/state`:

- `manifest.json`;
- `complete.json`;
- `steps/06-paths-settled.done.json`, the settled lab filesystem;
- `steps/09a-lab-fs-archive.done.json`, the lab archive record.

`internal/m5purge` `MA` binds them to the M-A report
(`docs/reports/m5-lab02-ma2-2026-11-22.md`, PR #552):

- the manifest, `5f12c26f…`;
- the receipt file, `daf16f1f…`: the sha256 of the receipt line M-A.6
  printed, plus its newline. r4 prints the canonical JSON it wrote (the
  `WriteJSON` encoder and `writeNew` give the same bytes);
- the install journal, `bc7cae92…`;
- the dump, `e2b3a39d…`;
- the lab archive, `61136b71…`: 844 files, 51 directories, 61,589,896 B;
- the full `inventory_sha256` of all 19 archived trees, taken from the
  receipt in the M-A evidence. The report shows only their prefixes.

The tool also binds r4's own `Installation` for the abandon mode
(`m3teardown.InstallM5W3cAbandon`). Through it come the anchors, the stage, the
allowlist, the candidate name and the abandoned owner and quarantine.

### The archive layout, taken from r4's code

These rules come from `internal/m3teardown` (`m5.go` `m5Allowlist`,
`m5_apply.go` `stepLabArchive`/`copyLab`, `m5_abandon.go`,
`m5_abandon_special.go`). Tests check them against r4's own applied archives
(below).

- **Renamed trees.** All of r4's M5 entries have mutation `exact`, or
  `sshd_fragment_removed` for the fragment. None is settled or forwarding:
  those trees are on the lab filesystem. Each archive target therefore equals
  the manifest's inventory, inode for inode. The tool refuses any other
  mutation.
- **The lab filesystem copy.** 09a copies the settled lab filesystem to
  `<data anchor>/lab-fs` and leaves out two things:
  - the paths in `verified_not_copied`: the candidate's two images, and in the
    abandon mode the abandoned owner's eight guest images;
  - the jail's special files, which are not in the settled inventory at all.

  A copy has new inodes. So the purge checks each path by kind, uid, gid, mode,
  size and sha256 against the settled record less the skipped paths, on the
  anchor's own device. The normalized digest (r4's `labNormal` encoding) must
  equal the receipt's. The skipped paths must be settled files with those
  digests, and they may only be the candidate's or the abandoned owner's
  `root.ext4`, `data.ext4` or `memory.bin`. Plan records each copied path's
  device and inode. Apply requires them, and a lab removal is bound to the inode
  plan observed.
- **The data anchor** holds only `owner.json` and `lab-fs`. A left-over
  `lab-fs.partial` refuses.

**The M-A evidence agrees with this layout.** The M.3 plan output's lab
inventory, with 02q's three moves and the skipped images applied, has 842
files and 51 directories. The receipt has 844 files. The difference is exactly
the two forwarding rollback records that step 03 writes after plan. The real
tree is known only to plan, which refuses anything else before it writes
anything but its own state directory.

### Purge set

A file is removed only if all of these hold:

- r4 recorded it as a regular file;
- exactly one row of `Secrets` names it, either by exact path or by an anchored
  whole-path pattern within one source tree;
- its recorded owner is one the row allows;
- it is owner-only. The one exception is the restore jail's
  `checkpoint-memory.bin` at `0444`.

Rows:

- **Control-plane private files** (required): the database URL, the TLS key,
  the node issuer key, the execution key and the bootstrap token.
- **The server CA key** (required).
- **Both ticket copies** (required).
- **Publication credentials** (optional).
- **Node identity**: `lab-fs/service-agent/identity.json`, which is required,
  and `.identity-<digits>`.
- **Certificate recovery** (three forms).
- **New for M5**: `guest-memory-image` and `guest-disk-image`, below the
  workspace or the abandon quarantine only.

The node agent, helper and guest code were swept for every secret written
under the installer `data_dir`. That sweep found these classes. It also found
that the host holds no guest credential (vsock has no key; the guest SSH host
key is only inside the disk images), and that the installer and forwarding
journals hold no secret.

For M-A the guest classes find nothing, because every guest image was verified
in place and not copied (#550). They exist for W6: a success-path archive
copies everything under r4's 1 GiB bound, so a 512 MiB `memory.bin` could be
in it.

**Kept and listed for review:**

- `kept_secret_like_names`.
- `kept_guest_data`: exec and file records, `*.result.json`, and Firecracker
  `state.bin`. These are vCPU and device state, not RAM; r4 archives them as
  evidence.

The teardown dump is kept as evidence, as it was for H3′.

**Retained:** every other recovery anchor on lab02, which for W6 includes the
M-A anchors. The tool inventories them stat-only, including ctime, and reads
no content. Plan records them, and apply requires them unchanged before the
first removal and after the last.

### Verification, removal, crash safety

These follow `lab-m3-purge`. The filesystem primitives are copied from
`internal/m3purge` so that the M3 tool's reviewed and pinned source stays
untouched.

- **Before any removal**, the tool checks:
  - the host;
  - that the r4 lock is free;
  - that nothing is mounted under a bound or retained anchor, the stage or the
    teardown state;
  - that each anchor is root `0700`, on ext4 or XFS, with r4's `owner.json`;
  - that the walker finds no hardlink, special file, setuid file, nested
    filesystem or symlink, except the archived enablement link;
  - that no process holds a secret open;
  - that the whole teardown state is unchanged.
- **For each removal**, the tool:
  1. opens the directory chain with `O_NOFOLLOW|O_DIRECTORY`;
  2. re-checks the file's identity and hashes it through one descriptor;
  3. writes an fsynced intent record;
  4. re-checks holders, ctime and mtime;
  5. calls `unlinkat`, fsyncs the directory, and writes a done record.
- **Crash safety:** resume works from the journal, and a completed apply
  returns the same receipt. Plan is one-run.
- **There is no overwrite.** The threat model is H3′'s, plus one point: the
  original node identity and the guest images were on the lab image that r4
  unlinked at 09d.

### Mac (part M)

`mac-secret-purge.py` is the M3 helper, adapted. It acts in place on
`$TOOLS/m5-lab02-<name>/private`. There is no move step like M3's H10, and
`$P` and its evidence directory must both be `0700`. It removes:

- `*.password`;
- `bootstrap.token`;
- `node.ticket`;
- `m5-forward-key`;
- `state-*/session.json`.

`observe` also lists, by name only, secret-looking names elsewhere in the
evidence directory, such as `enrollment-ticket.json` (CLI metadata) and
`stage-ticket*`.

A read-only names listing of W2's `$P` on 22 November found the expected seven
files. The runbook makes part M wait on the coordinator's precondition. Part M
runs only for evidence directories that no later window reads. W2′ and later
windows use new evidence directories, so the old W1–W3c and M-A `private/`
directories may be purged once the reinstall has started from fresh keys and
sessions. The runbook lists the eligible directories. Only
`m5-lab02-install-20261121/private` exists, and no other `m5-lab02-*`
directory has a `private/`.

## Tests

Go ran in `golang:1.27.3` as root on the lab-host runner, unprivileged, with
the lab gate open. Python ran under `/usr/bin/python3 -I` (3.9.6) and
`/bin/bash` 3.2.

- **`go test ./internal/m5purge ./cmd/lab-m5-purge`**, `go vet` (linux and
  darwin) and `gofmt`: all pass.
  - **Fixture.** An r4 M5 archive written by hand in the code-defined shape,
    for both modes, with two retained anchors. In the abandon mode, the
    quarantine, the skipped images and the special-file record. On the success
    path, a copied `memory.bin`, a `0444` restore-jail memory image, exec
    results and look-alikes.
  - **Plan and apply.** Exactly the expected 10 or 12 paths are removed, written
    out in the test. Every other path in the anchors and the teardown state is
    unchanged, inode for inode. The kept lists are exact. A second apply returns
    the same receipt, and a second plan refuses.
  - **Tamper cases.** There are 46, each run before plan and between plan and
    apply in both modes. A refusal changes nothing, and apply writes no journal
    record. They cover:
    - a secret rewritten, symlinked, hardlinked, copied, widened, re-owned or
      deleted, in a renamed tree and in the lab copy;
    - an unexpected file, a left-over `lab-fs.partial`, and evidence changed;
    - the owner record, the anchor's mode, and the anchor swapped for a symlink;
    - a retained anchor changed, touched by ctime only, or a new one appearing;
    - every teardown record and the dump changed;
    - the r4 lock held, a secret held open, mounts in five places, another
      filesystem type, and the wrong host.
  - **Binding and record tests:**
    - 16 Teardown bindings changed one at a time;
    - 26 receipt and manifest fields changed, with everything re-bound;
    - 7 inconsistent lab records, plus "copy and settled agree, receipt does
      not", plus an extra settled tree;
    - widened or edited plans (an inode or class changed, the kept lists, the
      retained list, the skip list);
    - recorded secret owner and mode, including `root:cp` on a memory image.
  - **Changes during apply and crash/resume:**
    - a later secret rewritten at the same size, replaced by an equal copy,
      chmod-ed (ctime only) or changed in size;
    - a kept file, a retained anchor or the teardown state changed before the
      receipt;
    - crash and resume at four fault points of removals 0, 4, 9 and the last,
      in both modes, plus before the receipt;
    - a torn record, a completion without an intent, an unexpected journal
      entry and a changed receipt;
    - the walker, the retained discovery and the production adapters.
- **End to end on r4's own archives.** `TestExportM5ArchivesForPurge` is
  test-only in `internal/m3teardown`, so the r4 binary is unchanged. It applies
  r4 to that package's M5 fixtures, the success path and the abandon mode, and
  exports the applied roots with their binding.
  `TestEndToEndOnRealR4Archives` then checks that:
  - r4's lab archive digest equals the purge's derivation of the copy;
  - the plan is exactly the eight required classes, `identity.json` included
    (nine removals in each mode);
  - apply removes them and nothing else.

  Command:
  `d=$(mktemp -d); M5PURGE_EXPORT=$d go test -run TestExportM5ArchivesForPurge ./internal/m3teardown && M5PURGE_EXPORT=$d go test -run TestEndToEnd ./internal/m5purge`.
- **`test_m5_lab02_purge.py`** (22 tests) passes. It covers:
  - every payload value refused before the host check, and W6 pending in every
    payload;
  - other anchor sets refused;
  - relocated stage, run and observe;
  - the observation checked against the Go table on the Go spec test's
    vectors, with the same class set;
  - the Mac helper.

  `test_m5_purge_pins.py` passes. The G10, G11a, G11b and G16 pin tests, the
  other M5 payload suites and `test_m3_lab02_fresh.py` (77 tests) still pass.

### Revert-sensitive mutations

Each check was mutated away, one at a time, in a container copy (the worktree
was never edited), and the suite was run against it.

- **Go: 67 of 70 killed.** The first pass had 10 survivors. The new tests
  listed above kill seven of them. The other three cannot be reached
  separately:
  - **The entry-mutation check.** r4's allowlist fixes every mutation, so the
    `EntrySpec` comparison refuses first. It guards a future r4 allowlist.
  - **The ambiguous-classification refusal.** No two rows overlap;
    `TestSecretsTable` pins the table.
  - **The lab copy's device check.** The walker already refuses any path on
    another device ("nested filesystem").
- **Mac helper: 17 of 18 killed.** The foreign-owner check needs a file owned
  by another user, which a non-root test cannot create.
- **Payloads: 14 of 15 killed.** The survivor (computing the class for
  directories) is equivalent: the tag is set only in the files-only branch.

## Independent review (22 November)

The review was strict and done before merge. It ran only read-only checks on
the Mac: names, hashes and JSON key shapes. No secret content was printed, and
the Mac tool was not run against real directories.

- **Bindings against the M-A evidence.** In
  `m5-lab02-ma2-20261122/apply/output.txt`, line 3 plus its newline hashes to
  `daf16f1f…`. r4 writes `complete.json` with `writeNew`, which is
  `json.Marshal` plus a newline. It prints the receipt with
  `json.Encoder.Encode`. The two give the same bytes.
  - The receipt's manifest, journal, dump, `lab_fs_archive` and all 19
    `archived[]` `inventory_sha256` values equal `MA` exactly, with the same
    set of targets.
  - `verified_not_copied` is the two candidate images plus the abandoned
    owner's eight images.
  - The six special files are the jail's.
  - The M.3 plan's lab inventory has `service-agent/identity.json` (node
    `61002:61002`, `0600`), so the required node-identity row finds its file.
    No other node-identity or certificate-recovery file is present.
- **Removal set.**
  - The `Secrets` rows equal H3′'s nine classes, with the node rows moved
    under `lab-fs/service-agent/`. Two guest-image rows are added, scoped to
    `workspace/` and `abandoned-*/`, which are the only places r4's
    `m5CheckLabFS` admits guest files.
  - The product code was swept again. Under the data directory, the node
    agent writes only `identity.json`, `.identity-*`, `certificate-recovery*`
    and `.certificate-recovery-*` as key material. Its other state (command
    inbox, checkpoints, exec and retention records) holds no credential.
  - `serviceinstall` writes only `ticket` and `publication-credentials.json`
    as secrets. The install tool's database password exists only in
    `private/database-url`.
  - The tool directory's key is the public `m5-forward.pub`.
- **The dump is kept, following H3′.** The schema keeps only hashes of
  passwords, tokens, tickets and states, plus public certificates. Exec and
  file bodies are guest data, which the coordinator accepted keeping. The
  database and its role are dropped and the CP is gone, so nothing in the
  dump authenticates anywhere.
- **Mac.** The only `m5-lab02-*` directory with a `private/` is
  `install-20261121`, and it holds the seven files. A byte scan of every file
  under `$TOOLS` found no copy of any of the seven values outside `$P`, and
  none in the files `$P` keeps. The runbook now states the coordinator's
  precondition verbatim and lists the eligible directories.
- **Mutation spot-check**, on the PR merged with the current base:
  - **Go: 20 mutants, 18 killed.** The two survivors are now killed by new
    tests:
    - removing the absent-without-intent refusal inside `remove`
      (`TestRemovalVanishedWithoutIntentRefuses`);
    - removing the holder re-check just before the unlink
      (`TestHeldOpenJustBeforeItsRemovalRefuses`).
  - **Mac: 12 mutants, 10 killed.**
    - The foreign-owner survivor needs root, as the report says.
    - Widening the session rule to any `session.json` survived. It is now
      killed by `test_look_alike_names_are_kept`.
  - **Payloads: 5 of 5 killed.**

## Reproducible build

From `3408a7d8f913306fb637b36d80637a01f16512ac`, built twice, with cold module
caches, on the lab host. Later commits in this PR change only Markdown.

```bash
git archive <commit> | ssh root@<lab host> "docker run -i --rm -e CGO_ENABLED=0 -e GOOS=linux -e GOARCH=amd64 golang:1.27.3 \
  sh -c 'mkdir /src && cd /src && tar -xf - && go build -trimpath -buildvcs=false -ldflags=-buildid= -o /tmp/lab-m5-purge ./cmd/lab-m5-purge && sha256sum /tmp/lab-m5-purge'"
```

Both builds give `fb96c42a08c2487c4c4e7e583f0a8bda718611d71a963e592402f28cf4ae7f6b`
(9,109,740 B). This is not the pin. The pins PR builds the binary the same way
from this PR's merge commit (runbook L.2).

## What this does not establish

- **Nothing ran on lab02.** The real M-A tree is known only from the M-A
  evidence (the M.3 plan's lab inventory and the receipt). The M-A plan
  verifies it. A difference is a stop for review, never an edit on lab02.
- **The W6 values do not exist yet.** The W6 binding needs a pin PR (the
  runbook's checklist), which also needs the W2′ r4 `Installation`.
- **No erasure of the media.** See the threat model.
- **`state.bin` and the exec and file records are kept.** They are listed for
  review. Removing them would need a reviewed class.
- `docs/implementation-tracker.md` is not updated.
