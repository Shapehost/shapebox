# LW1: release N on lab02, fresh install and passive checks

**LW1 remains on hold as of 13 December 2026.** This is the historical
27 November procedure. Do not execute its old commands against a current
release. The [format 4 checks](release-n-format4.md) support offline
review. The [capacity review](../reports/release-n-capacity-2026-12-13.md)
and [profile sequence](../reports/release-n-profile-sequence-2026-12-13.md)
supersede the assumption in C.1 that a single node can qualify both
images. A reviewed live installer, a feasible sequence and new pins are
still required. The separate disk campaign and image builds do not close LW1.

The original [lab evidence plan](../lab-evidence-plan.md#group-a-release-n-on-lab02)
used the M3 and M5 procedures on `codex/network-retention-integration`.
Preserve those pins for historical comparison only.

It covers:

- **A.** pre-checks;
- **B.** release N: build and sign (Mac), deliver and verify (lab02), desktop and
  minimal candidates with the release-N guest agent;
- **C.** the release-N install-tool pin PR (no lab access);
- **D.** fresh install on lab02 after the M5-H9 purge, with the upgrade-check
  preflight before and after the first control-plane start;
- **E.** node enrollment, Ready and the service-split checks;
- **F.** passive checks: two node certificate renewals (LAB-22), the renewal
  allow-probe retry step, the migration list (SNP-32 part);
- **G.** evidence and report.

LW1 leaves install A running. It has no teardown of its own: install A ends in
LW14. A refusal before D.3 leaves nothing to tear down (see
[Settlement](#settlement-and-stop-table)).

## What this window closes, and what it does not

| Register row | LW1 result | Remainder |
| --- | --- | --- |
| [LAB-22](../security/findings-register.md#lab-22) | **closes** on two observed one-hour node certificate renewals with CP and node evidence ([F.1](#f1-two-node-certificate-renewals-lab-22)) | none in this row |
| [SNP-32](../security/findings-register.md#snp-32) | **part**: migration 0026 applied on the lab VM, read from the ledger by `upgrade-check` ([F.3](#f3-migration-list-and-the-applied-ledger)) | v2 runtime acceptance with interrupted cleanup and abort (LW9) |
| [LAB-21](../security/findings-register.md#lab-21) | **part**: the release-N guest agent is the one baked into both candidates ([B.3](#b3-candidates-with-the-release-n-guest-agent)) | the workflow qualification of that agent+release pair (LW2) |

The renewal allow-probe retry step ([F.2](#f2-renewal-allow-probe-retry-read-only))
is not a register row of its own; it records the
[SEC-59](../security/findings-register.md#sec-59) field evidence its runbook names.

LW1 does **not** show: any workload, checkpoint, fault, reboot or teardown
behaviour; production release custody (REL-02 stays open: a disposable test key
is a lab release, not a production one); any upgrade path (this is a fresh
install, so the `upgrade-check` output only proves the ledger, not an upgrade).

## Prerequisites

### Windows and state

| ID | Prerequisite | Check |
| --- | --- | --- |
| P-W6 | M5 W6 (teardown) done, with its report merged | the tracker's execution-order step 5 names W6 done |
| P-H9 | M5-H9 purge done (separate reviewed tool after M.6), report merged | the tracker names the purge done; [M5 runbook, M5-H9](m5-lab02-installed-transition.md#m5-h9-purge-of-the-archived-secrets) |
| P-BOOT | lab02 has **not** rebooted since W6, or the coordinator recorded the new boot ID as LW1's baseline | A.4 prints the boot ID; record it as `BOOT_A` |
| P-OWN | the coordinator holds lab02 ownership and writes this window's scope (the plan's "no human input" assumption) | task brief |

### Human inputs

The delegate records each answer verbatim in the report and stops if one is
missing. None has a default; the delegate never chooses one.

| ID | Decision | Needed by | Form of the answer |
| --- | --- | --- | --- |
| **H-KEY** (release part) | Release-N signing key custody. The key is a **parameter** of B.1, never chosen by the delegate. | B.1 | exactly one of: `disposable-lab` (a fresh Ed25519 key generated, used and discarded inside the network-less build container, as in [M3 C.1](m3-lab02-fresh-cycle.md#c1-build-the-signed-lab-release-and-mac-vmctl-mac); only the public key leaves it; REL-02 accepts this for the lab only) or `custodian` (a custody holder signs). `custodian` **stops B.1**: this runbook has no reviewed procedure for bringing a held key into the build, so that answer needs its own reviewed runbook first |
| **H-N1** | `REV_N`: the release commit, 40 hex, one reviewed commit of `codex/network-retention-integration`, and its version `v0.0.0-lab+m5.<REV8>` | B.1 | the commit, its review link |
| **H-N2** | Install shape for install A (decided before C; it binds LW2–LW14) | C | the four answers of [C.1](#c1-install-shape-decisions-h-n2) |
| **H-N3** | `N` for the allow-probe retry step | F.2 | an integer ≥ 2 (the step's runbook leaves N to the coordinator) |
| **H-WIN** | Approval of the C pin PR and of the LW1 window | C, A | review approval; window approval in the brief |

The plan lists H-KEY for the drill authority keys (LW10, LW12). The release
signing key is a separate custody question under the same key; an answer for one
is not an answer for the other.

### Source and tool prerequisites

"Exists" means the command or file is in this tree at the cited line. "Gap"
means it must be added by a reviewed PR before the step that needs it.

| ID | Item | State |
| --- | --- | --- |
| S-1 | `release-build` with `--signing-key-file` ("protected external PKCS8 PEM") | exists: `cmd/release-build/main.go:34` |
| S-2 | The release ships `control-plane`, `control-plane-recovery`, `guest-agent`, `node-agent`, `vmctl` | exists: `internal/releasebuild/build.go:32` |
| S-3 | `vmctl release verify\|extract --manifest --signature --archive --trusted-key --version --os --arch [--destination]` | exists: `cmd/shapebox/release.go:23-42` |
| S-4 | M5 release verify payload, any `v0.0.0-lab+m5.<REL>` version | exists: `scripts/lab/m5_lab02/release-verify.sh:1-6` (pinned in the [M5 pin table](m5-lab02-installed-transition.md#pins-of-the-committed-m5-files)) |
| S-5 | Candidate payloads taking `AGENT_SHA`: desktop (`scripts/lab/m3_lab02_fresh/desktop-admission.sh:15`) and minimal (`scripts/lab/m5_lab02/minimal-build.sh:17`, `scripts/lab/m5_lab02/minimal-verify.sh:22`) | exists |
| S-6 | `control-plane-recovery upgrade-check --config SERVER.json [--timeout 30s]`, read-only, "run from the new release" (#755, `78a9fc05`) | exists: `cmd/control-plane-recovery/main.go:31`, `:144-153`; `internal/cprecovery/upgradecheck.go:12-17` |
| S-7 | `upgrade-check` reads the database URL file only when it is owned by the effective user, so it must run as the CP account | exists: `internal/config/config.go:247-253` |
| S-8 | The service-install apply result `SplitServicesRunning` | exists: `internal/serviceinstall/replay.go:219` |
| S-9 | `vmctl user nodes` prints `certificate_expires_at` per node | exists: `internal/enrollment/store.go:110` |
| S-10 | `vmctl user enrollment-ticket --ttl-seconds` (60..3600) and the onboarding commands of [M3 D.5–D.7](m3-lab02-fresh-cycle.md#d5-enrollment-ticket-and-node-inputs-complete-d5d7-within-the-10-minute-ticket-ttl) | exists: `cmd/shapebox/user_onboarding.go:18`, `:37` |
| S-11 | Read-only node journal payload (`SINCE`/`UNTIL`, ≤ 3600 s) | exists: `scripts/lab/m5_lab02/node-journal.sh:1-8` |
| **G-N1** | **Release-N install tool**: the G3 tool is pinned to release A2 of `REV_S2` (`scripts/lab/m5_lab02_install.py:154-175`) and refuses anything else, and it does not install `control-plane-recovery` (`scripts/lab/m5_lab02_install.py:781-782`) | **gap**: the [C pin PR](#c2-the-release-n-install-tool-pin-pr) |
| **G-N2** | Its tests and pin rows | **gap**: same PR, then a pins PR (as P-7 and G11b did) |

The [December rehearsal](../reports/local-storage-recovery-2026-12-13.md#managed-roles-and-migrations)
at `7ef4b789f` verified 0001–0098. Publication credential holders,
retained history truncate guards and the release security floor landed
as 0081, 0082 and 0083 respectively. Recompute the full list at each
candidate. The following tables describe the historical base only.

The migrations on the November base were 0001–0080; the last five are 0076–0080:

| Migration | What it adds | Source |
| --- | --- | --- |
| 0076 | `node_certificates.issuer_sha256` (OPS-05 K2) | `migrations/0076_node_certificate_issuer.sql:1-6` |
| 0077 | dead-VMM exit observation (INS-40) | `migrations/0077_machine_vmm_exit.sql:1-6` |
| 0078 | append-only audit event chain (SEC-07 S1) | `migrations/0078_audit_events.sql:1-6` |
| 0079 | node CA rotation state (OPS-05 K2b) | `migrations/0079_node_ca_rotation.sql:1-6` |
| 0080 | operation scan indexes (OPS-14/OPS-17), the one registered slow migration | `migrations/0080_operation_scan_indexes.sql:1-6`; `migrations/upgrade_check.go:39-50` |

On 27 November three unmerged branches each carried
a **different** 0081:

| Branch | PR | Head | File |
| --- | --- | --- | --- |
| `codex/snp-06-holders-s1` | #747 (open) | `a8692936` | `0081_publication_credential_holders.sql` |
| `codex/rel-05-a0-a3` | #751 (open) | `4912039c` | `0081_release_security_floor.sql` |
| `codex/append-only-truncate-guards` | none yet | `daa0dcdd` | `0081_retained_history_truncate_guard.sql` |

At most one of them can keep 0081; the others must renumber (0082, …) in their
own review. This table is not the list release N gets: the embedded list is
`migrationPlan()` and `const Version` in `migrations/migrate.go` (`:256`, `:354`),
one `//go:embed` per file (`migrations/migrate.go:253`), and B.1 records it from
`REV_N` itself. Migrations must be contiguous: the runner and `upgrade-check`
both refuse a gap or a drifted name or checksum (`migrations/upgrade_check.go:149-153`).
B.1 stops before the build if `REV_N` has two files with one number, a gap, a
file that is not embedded, or a `Version` that differs from the file count.

### What `REV_N` must contain

Check each with `git merge-base --is-ancestor <merge> "$REV_N"` (B.1 runs the
loop). The PRs are the ones the plan names for release N:

| PR | Merge | Why |
| --- | --- | --- |
| #632, #633 | `f65dd189`, `1c12f362` | CP and node qualification-row retention; without them a node goes `Validating` for good after about 9 days |
| #683 | `1ff10d9d` | LNX-01 interrupted create (LW4) |
| #701 | `16124d53` | INS-04 OOM capacity (LW7) |
| #734 | `1b00d1c1` | OPS-10 helper metrics (LW4) |
| #682 | `f4255907` | OPS-03 backup schedule (LW12) |
| #696, #700, #720, #725 | `04ccf5d5`, `81947b8f`, `dff229db`, `a4e0b846` | OPS-36 / OPS-05 K0–K2b (LW12) |
| #726 | `5a6de38d` | OPS-09 non-superuser restore (LW12) |
| #724, #743 | `d71a7d09`, `6b0a4316` | SEC-15 restart replay tests (LW13 needs the same source) |
| #713 | `0b475a81` | INS-40 dead-VMM report (migration 0077) |
| #705 | `f8fe7706` | SEC-06 guest IPv4 hardening |
| #680, #719 | `35b6afcb`, `940dde02` | CKP-06 reboot inventory adapters (LW13) |
| #746 | `ea2af34e` | CKP-02 T0–T2 teardown planner (LW14) |
| #755 | `78a9fc05` | `upgrade-check` preflight (D.3, F.3) |
| #161 | `4288d6d4` | lifecycle cleanup priority (CKP-31, LW8) |

**CKP-06 P1** ([design](../design/reboot-inventory-remaining-families.md#4-slices),
`qualification-provenance` adapter) is not merged on this base; it is in
progress in #756 (`codex/ckp-06-p1-provenance`, open, partial). Every install with
a resource envelope writes provenance captures into the registered root, so
without P1 every reboot inventory of install A refuses
`qualification_provenance_history`
(`docs/design/reboot-inventory-remaining-families.md:20-25`). If P1 merges before
`REV_N` is chosen, include it. If it does not, LW13 can only show the refusal;
record that in the report as a known LW13 limit, not a reason to wait.

## Conventions

Fresh-cycle [conventions](m3-lab02-fresh-cycle.md#conventions-for-every-phase)
apply unchanged: `/bin/bash`, absolute paths, no sandbox for lab commands, the
`compose`/`send` helpers, pin checks of `qga.py`, `upload.py`,
`parent-observe.py` and every payload before first use, and its general stop
conditions, with one change: the boot-ID stop compares with `BOOT_A` from A.4,
not with `d7a1d856…`.

```bash
TOOLS=$HOME/.local/share/agents-cloud-tools
Q=$TOOLS/fresh-m0-02-33oqxraz/qga.py; U=$TOOLS/fresh-m0-02-33oqxraz/upload.py; PO=$TOOLS/parent-observe.py
K=<clean checkout at or after the C pins merge>      # git status --porcelain --ignored is empty
X=$K/scripts/lab/m3_lab02_fresh; X5=$K/scripts/lab/m5_lab02
DAY=<YYYYMMDD, UTC day the phase starts>
compose() { local out=$1 p=$2; shift 2; ( umask 077; { printf '%s\n' "$@"; cat "$p"; } > "$out" ); shasum -a 256 "$out"; }
send() { /usr/bin/python3 "$Q" "$1" < "$2"; echo "qga_exit=$?"; }
E=$TOOLS/release-n-lw1-<phase>-$DAY          # one new evidence directory per sitting
I=$TOOLS/release-n-lab02-install-<DAY of D>; P=$I/private   # D's directories; P holds the CA, sessions, passwords, keys
V=$R/tools/vmctl-darwin                       # built in B.1
C=(--origin https://127.0.0.1:18443 --ca-file "$P/server-ca.pem"); A=(--state-dir "$P/state-admin")
```

## A. Pre-checks (every LW1 sitting)

1. Fresh-cycle [A.1](m3-lab02-fresh-cycle.md#a1-mac-power-state) (Mac on AC, lid
   open, full wake, no sleep in the last 30 minutes, bounded `caffeinate`),
   [A.2](m3-lab02-fresh-cycle.md#a2-port-18443) (port 18443 free) and
   [A.3](m3-lab02-fresh-cycle.md#a3-docker) (Docker under the lab gate).
2. M5 [A.G](m5-lab02-installed-transition.md#ag-lab-host-drain-and-the-parent-comparison-every-window):
   close the gate first, then `parent-observe.py` into `$E/parent-drain-check.json`;
   no `<run>-pg`/`<run>-go` container.
3. M5 [A.P](m5-lab02-installed-transition.md#ap-parent-capacity-pre-check-before-w2-and-before-w3)
   before D (`parent_capacity_ok: true`).
4. Fresh-cycle [A.4](m3-lab02-fresh-cycle.md#a4-lab02-and-parent-baseline-read-only)
   (`observe-state.sh`, `parent-before.json`). Pass for LW1, **before D**: no
   `reboot-required`; CP, helper, node and network units `not-found`; no
   `127.0.0.1:18443` listener; `no_vmm`; no M5 lab XFS mount or loop device
   (the M5-H9 report's absence observation still holds). Record the boot ID as
   `BOOT_A`. **After D**, the pass is the M5 A form (CP `active`, helper and
   node `active`, network `active/exited`, one listener) with boot `BOOT_A`.

If any check fails, do not start the sitting.

## B. Release N and candidates

### B.1 Build and sign release N (Mac)

Exactly [M3 C.1](m3-lab02-fresh-cycle.md#c1-build-the-signed-lab-release-and-mac-vmctl-mac)
(module volume with network and no key; a git pack of exactly `REV_N`; one
`--network none` `golang:1.27.3` container that builds `release-build`, runs it
twice and diffs the two outputs; the Mac `vmctl-darwin` built twice), with these
values:

```bash
REV=<H-N1, 40 hex>; REV8=${REV:0:8}; VER=v0.0.0-lab+m5.$REV8
KEY_MODE=<H-KEY answer, verbatim>
[ "$KEY_MODE" = disposable-lab ] || echo "STOP: H-KEY is not disposable-lab"         # any output: stop here
R=$TOOLS/release-n-$REV8-$DAY; mkdir -m 0700 "$R" "$R/tools"
SRC=$R/src; git -C "$K" worktree add --detach "$SRC" "$REV"
for m in f65dd189 1c12f362 1ff10d9d 16124d53 1b00d1c1 f4255907 04ccf5d5 81947b8f dff229db a4e0b846 \
         5a6de38d d71a7d09 6b0a4316 0b475a81 f8fe7706 35b6afcb 940dde02 ea2af34e 78a9fc05 4288d6d4; do
  git -C "$SRC" merge-base --is-ancestor "$m" HEAD || echo "MISSING $m"; done        # must print nothing
ls "$SRC/migrations" | grep -E '^[0-9]{4}_.*\.sql$' > "$R/migrations.txt"
MV=$(sed -n 's/^const Version int64 = \([0-9]*\)$/\1/p' "$SRC/migrations/migrate.go"); echo "Version=$MV"
cut -c1-4 "$R/migrations.txt" | uniq -d                                                # duplicate numbers: must print nothing
diff <(cut -c1-4 "$R/migrations.txt") <(seq -f %04g 1 "$MV")                           # gap or count != Version: must print nothing
diff "$R/migrations.txt" <(sed -n 's|^//go:embed \([0-9]\{4\}_.*\.sql\)$|\1|p' "$SRC/migrations/migrate.go" | sort)   # must print nothing
tail -3 "$R/migrations.txt"
```

Any output from the three checks stops B.1 before the build: report the list
and the branches involved (see the 0081 table above). Record `Version` and the
full list in the report; D.3b compares with it.

Then the M3 C.1 module, pack and `build.sh` blocks, with `VER` as above and the
`release-build` call plus `--manifest-format 1` (the default is format 3 since 2026-12-06; the M5 payload's pinned `verify-bootstrap.py` accepts only format 1; `scripts/lab/release_n_build.py` checks it):
`--repository /src --output /out/build-$b --version "$VER" --signing-key-file /k/release-signing-test.key --go /usr/local/go/bin/go --manifest-format 1`.
With `KEY_MODE=disposable-lab` the key is generated in the container by
`openssl genpkey -algorithm ed25519`, exactly as M3 C.1 does, and is discarded
with it. The delegate never writes a private key to the Mac, a volume or the
output tar.

The build container also builds two Linux tools that are not in the release
(`internal/releasebuild/build.go:32`): `guest-bootstrap`, for the snapshot
initrd that [LW8](release-n-linux-100-cycle.md) needs, and
`reboot-inventory-inspect`, the read-only diagnostic of
[LW13](release-n-reboot-replay.md) (S-1). Both are `//go:build linux`. Add to
`build.sh`, after the `diff -r /out/build-a /out/build-b` line and before the
final `git status` check:

```bash
for t in guest-bootstrap reboot-inventory-inspect; do
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -trimpath -o /out/$t ./cmd/$t; done
```

The `tar -tvf` listing of M3 C.1 then also shows `guest-bootstrap` and
`reboot-inventory-inspect`, and still nothing else.

Pass: as M3 C.1 (no `MISSING`, clean worktree before and after, `build_exit=0`,
`go version go1.27.3`, no private key in the listing, `diff -r` of the two builds
empty) plus: the three migration checks empty; `source_commit` in the manifest is
`REV`; the unit `share/systemd/agents-cloud-control-plane.service` and the
sysusers file keep the pins of `scripts/lab/m5_lab02_install.py:164-165`
(`6178afe7…`, `648519ac…`). A different unit or sysusers hash stops B (the tool
and the LW14 teardown assumptions would need review). Record the archive,
manifest, signature, companion, public-key, `guest-bootstrap`,
`reboot-inventory-inspect`, `build.sh` and `src.pack` hashes and the manifest's
file values (M3 C.1's reader).

### B.2 Deliver and verify on lab02

Fresh-cycle `release-stage.sh` (`REL=$REV8 DAY=$DAY`), the six uploads of
[M3 C.2](m3-lab02-fresh-cycle.md#c2-deliver-and-verify-the-release-on-lab02),
then the **M5** verify payload, which accepts the `m5` profile tag:

```bash
compose "$E/release-verify.sh" "$X5/release-verify.sh" REL=$REV8 DAY=$DAY VER=$VER ARCHIVE_SHA=<..> \
  MANIFEST_SHA=<..> SIG_SHA=<..> COMPANION_SHA=<..> KEY_SHA=<..>
send "$E/release-verify" "$E/release-verify.sh"
```

Pass: every hash `OK`, the bootstrap receipt `verified: true` and `executed:
false`, both wrong-version refusals, the verify receipt naming `REV` and the
archive hash, and the extracted `bin/*` equal to the manifest values. Never
resend: the payload refuses a second extraction.

### B.3 Candidates with the release-N guest agent

`AGENT=<manifest value of bin/guest-agent>`. Build both candidates, one at a
time, each with its pinned payloads:

| Candidate | Payloads, in order | Pass |
| --- | --- | --- |
| desktop (LW2, LW3, LW6) | fresh-cycle `desktop-stage.sh`, uploads, `desktop-admission.sh AGENT_SHA=$AGENT`, `desktop-build.sh AGENT_SHA=$AGENT`, `candidate-verify.sh CANDIDATE=… AGENT_SHA=$AGENT` ([M3 C.3–C.5](m3-lab02-fresh-cycle.md#c3-stage-the-desktop-builder)) | `ADMISSION_OK`, `builder_exit=0`, `CANDIDATE_OK` |
| minimal (LW4, LW5, LW7, LW8, LW13) | `minimal-stage.sh`, `minimal-admission.sh`, `minimal-build.sh`, `minimal-verify.sh` ([M5 B.3](m5-lab02-installed-transition.md#b3-guest-image-the-minimal-linux-candidate)), each with `AGENT_SHA=$AGENT` | `CANDIDATE_OK` |

Record both `== pins` blocks (`root.ext4`, `data.ext4`, `build-manifest.json`,
`SHA256SUMS`). Both are **unqualified** until E.3. A rebuild is a new reviewed
decision; never resend a build payload. LAB-21's part is the line "the
candidate's guest agent is the release's `bin/guest-agent`" in both verify
outputs.

Then parent comparison (`parent-after.json` equal to `parent-before.json`),
close the gate, and remove the release worktree from `K` (keep `$R`).

### B.4 The LW8 disk run comes before D (H-SLOT)

**H-SLOT = S0, approved by the coordinator on 27 November 2026 under the user's
22 November delegation** ([LW8, the slot](release-n-linux-100-cycle.md#the-slot-this-run-cannot-share-lab02-with-install-a)).
The disk-half 100-cycle harness refuses to run beside any installation
(`scripts/lab/service_split_smoke.py:560-563`, `:564-566`, `:577-581`), so it
runs after B and **before D**. D does not start until the LW8 disk report is
merged with either a pass (its E.3 observation shows no installation left) or,
after a failure, a completed typed recovery and reviewed teardown of the
retained run. Re-run A.4 with the pre-D pass before D.

## C. The install-shape decisions and the install-tool pin PR (no lab access)

### C.1 Install-shape decisions (H-N2)

Install A serves LW1–LW14, so its shape is fixed here. The G3 tool's shape was
chosen for one transition proof on a boot that must not change
([why lab02 must not reboot](m5-lab02-installed-transition.md#why-lab02-must-not-reboot));
three of its choices conflict with LW13 (a real reboot) and LW2 (desktop):

| # | Question | G3 value | Recommendation for install A | Why |
| --- | --- | --- | --- | --- |
| 1 | Services enabled at boot | `ENABLE_SERVICE = False` (`scripts/lab/m5_lab02_install.py:194`) | **`true`** | LW13 must observe what a real reboot brings back without an operator start; with `false` the node and helper stay down after the reboot and the window measures the operator, not the product |
| 2 | Installer `data_dir` | a loop-mounted 64 GiB XFS image with no fstab entry or unit, so "after a reboot the image is present with no loop device or mount" ([M5, nested mount](m5-lab02-installed-transition.md#g3-the-m5-install-tool)) | **lab02's data XFS directly** (`/var/lib/agents-cloud`, the M3 shape), with a fixed workspace directory | the reboot inventory registers the old fleet workspace root; an unmounted root after the reboot has no typed path. The data XFS came back `rw` after the 17 November reboot ([report](../reports/lab02-reboot-149-2026-11-17.md)) |
| 3 | `reboot_recovery` in the service-install config | absent; `plan-review` refuses it (`scripts/lab/m5_lab02_install.py:1237`) | **present**: `state_directory` and `allowed_parents` (`internal/serviceinstall/reboot_recovery.go:12-15`), pre-provisioned: the state directory owned `0:61002` mode `0700` (`internal/serviceinstall/reboot_recovery.go:50`); each allowed parent root-owned and not group- or other-writable (`:60`), 1–16 parents, sorted, none nested in another or in the state directory (`:21-38`) | the recovery-only root opening needs it; adding it later is a re-plan of a live install |
| 4 | Templates | `m5-linux-minimal` only | **both**: `linux-desktop` (desktop candidate) and the minimal template, on one artifact policy each | LW2 needs desktop; LW4, LW5, LW7 and LW13 the minimal shape |

Kept from G3: `resource_envelope: true` with the same resource policy (LW4,
LW7); `relay_project_percent: 50` (`scripts/lab/m5_lab02_install.py:200`);
`automatic_qualification: true`; the smoke profile with
`"restricted_network": true` **and** `"qualification_allow_probe_retry": true`
(the [allow-probe step](renewal-allow-probe-retry-lab.md#preconditions) needs
both). The resume retirement policy (version 2) names release N's
`bin/node-agent`.

Capacity is a new derivation for the union of LW2–LW13 workloads, not the G3
chain figure (25472 MiB). The pin PR derives it from the admission checks, as
[M5 sizing](m5-lab02-installed-transition.md#sizing-derivation) did, and
records it in its description. The delegate does not choose it.

**Who answers H-N2.** The four answers are install-shape choices of a lab
install, like the M3 and M5 shapes the coordinator wrote. None needs hardware,
a new host disk, key custody or parent power control. The user's M5-H3
(minimal profile) and M5-H11 (no new host disk) decisions covered the G3
transition proof only ([M5](m5-lab02-installed-transition.md#minimal-profile-m5-h3-and-the-image-location-m5-h11)),
and answer (2) needs no image and no new disk. So H-N2 is the **coordinator's**
decision, recorded in the C pin PR. Two outcomes make it an **owner** question
instead, and the delegate stops C there: the capacity derivation does not fit
lab02's existing data XFS without freeing space or adding a disk (D-01/D-02:
"no additional hardware, VMs only"), or an answer would change the parent or
another VM.

### C.2 The release-N install tool pin PR

One PR against integration, drafted from B.1–B.3 and H-N2, reviewed
independently. Recommended form: a new `scripts/lab/release_n_lab02_install.py`
derived from the G3 tool (which stays unchanged, as G3 left the M3 tool
unchanged), with its payload directory and tests. It changes:

| Item | Value | Source |
| --- | --- | --- |
| `RELEASE_VERSION`, `RELEASE_ARCHIVE_SHA`, `RELEASE_MANIFEST_SHA`, `RELEASE_COMPANION_SHA`, `RELEASE_KEY_ID`, `RELEASE_DIR_NAME` | release N | B.1, B.2 |
| `RELEASE_PINS` | the manifest's `bin/control-plane`, `bin/vmctl`, `bin/node-agent`, **`bin/control-plane-recovery`** (new), unit and sysusers unchanged | B.1 |
| `cp-prepare` | also copies `bin/control-plane-recovery` to `/opt/agents-cloud/bin` (pinned, `0755`) | new |
| new read-only step `upgrade-check` | runs `/opt/agents-cloud/bin/control-plane-recovery upgrade-check --config /etc/agents-cloud/control-plane.json --timeout 30s` as `agents-cloud-cp` and prints its JSON | new; S-6, S-7 |
| `GUEST_AGENT_SHA`, desktop and minimal `CANDIDATE_*` pins, `FORBIDDEN_CANDIDATES` (adds every REV_S* candidate) | B.3 | B.3 |
| `ENABLE_SERVICE`, `data_dir`, `reboot_recovery`, templates, capacity | H-N2 | C.1 |
| smoke profile keys | `restricted_network: true`, `qualification_allow_probe_retry: true` | C.1 |

Tests assert each new pin, the `upgrade-check` argv and user, the refusal of a
release other than N, and that `plan-review` requires (not refuses)
`reboot_recovery` when H-N2 (3) is `present`. A follow-up pins PR records the
tool's `TOOL_SHA` and the payload rows. Until both merge, D does not start.

## D. Fresh install (after C)

Follow [M5 D](m5-lab02-installed-transition.md#d-fresh-installation-window-w2)
step by step with the release-N tool instead of G3, and the answers of H-N2.
What differs:

| Step | Release-N install | Pass |
| --- | --- | --- |
| D.1 | `install-stage.sh WHAT=dir`, uploads, `install-seal.sh`, `install-tool.sh STEP=preflight` | as M5 D.1 with `pins_missing: []`, and with the data-dir checks of H-N2 (2) instead of `image_filesystem`/`lab_image_fits` |
| D.1a | none if H-N2 (2) is the data XFS (no `data-fs`) | — |
| D.2 | `STEP=route-account` | as M5 D.2 |
| D.3a | `STEP=cp-prepare` | receipt lists `bin/control-plane-recovery` with the B.1 hash |
| **D.3b** | `STEP=upgrade-check` (read-only), **before** `cp-start` | see below |
| D.3c | `STEP=cp-start`, fetch CA and token, redeem | as [M3 D.3](m3-lab02-fresh-cycle.md#d3-control-plane) |
| **D.3d** | `STEP=upgrade-check` again, right after `cp-start` | see below |
| D.4–D.8 | as M5 D.4–D.8, then E | as there, plus the H-N2 rows |

**Upgrade-check before the first start (D.3b).** `cp-prepare` creates an empty
database (`scripts/lab/m5_lab02_install.py:792-793`). In the G3 tool the first
apply is `vmctl bootstrap` inside `cp-start` (`scripts/lab/m5_lab02_install.py:848`,
`cmd/shapebox/main.go:130`), before the unit starts; the control plane also
applies at its own start (`cmd/control-plane/main.go:102`). So D.3b must run
after `cp-prepare` and before `cp-start`. Expected JSON on a fresh database:

- `applied_version: 0` (no `schema_migrations` table yet), `embedded_version`
  equal to B.1's `Version` and to the number of lines in `$R/migrations.txt`;
- `pending_migrations` lists every migration in order, names and SHA-256s; the
  last entries are 0076–0080, then every later migration B.1 listed, and nothing else;
- `slow_migrations` contains migration 80, then migration 101 if present
  in B.1. Migration 80 covers `operations` and `operation_transitions`
  with thresholds of 2,000,000 and 10,000,000 rows and three absent indexes.
  Migration 101 covers `outbox_events` with a threshold of 1,000,000 rows
  and an absent `outbox_runtime_age` index. Each estimate must be zero,
  each threshold flag and prebuild recommendation false, and each
  [registry entry](../../migrations/upgrade_check.go) must carry the
  reviewed document reference and below-threshold advice. Refuse missing,
  reordered or extra entries and any repair statements.
- top-level `prebuild_recommended: false`.

**Upgrade-check after the first start (D.3d).** Expected: `applied_version` =
`embedded_version`, `pending_migrations: []`, `slow_migrations: []`. The tool
refuses with `migrations: … newer database` or `… differs from this release` on
an unknown or drifted entry (`internal/cprecovery/upgradecheck.go:39-42`); either
is a stop.

`prebuild_recommended: true`, any refusal, or an `embedded_version` other than
the B.1 count stops D. On a fresh install nothing here is an upgrade; do **not**
run any of the printed `CREATE INDEX CONCURRENTLY` statements.

## E. Enrollment, Ready and the service-split checks

### E.1 Enrollment

As [M3 D.5–D.7](m3-lab02-fresh-cycle.md#d5-enrollment-ticket-and-node-inputs-complete-d5d7-within-the-10-minute-ticket-ttl):
`vmctl user enrollment-ticket --pool lab --request lw1-$DAY-enroll --ttl-seconds 600 --output "$P/node.ticket"`,
upload, `STEP=node-prepare NODE=<reserved_node_id>`, `node-plan.sh` (with the
tool's `plan-review`), `node-apply.sh ATTEMPT=apply`. Complete D.5–D.7 within the
ticket TTL; if more than 8 minutes pass before D.6, stop (an expired ticket is a
new review).

### E.2 Service-split checks

Pass, all of:

- `apply_exit=0` and status `SplitServicesRunning` (`internal/serviceinstall/replay.go:219`), `replayed: false`;
- `observe-service-cgroups.sh`: CP, helper and node each `active` with their own
  `MainPID` in their own cgroup (`/system.slice/agents-cloud-helper.service`,
  `/system.slice/agents-cloud-node.service`), the network unit `active/exited`,
  no process of one unit in another's cgroup;
- the helper runs as root and the node agent as UID 61002 (the dedicated node
  account; the CP account's ID is read from the `cp-prepare` receipt, never
  assumed);
- with H-N2 (1) `true`: each node unit `enabled`; with `false`: `disabled`, and
  the report says LW13 then measures an operator start;
- `helper.json` carries the resource policy, the capacity, the version-2
  retirement policy naming release N's `bin/node-agent`, and (H-N2 (3))
  `reboot_recovery` with the planned directory identities.

### E.3 Registration and Ready

The four specifications of M3 D.7 per template (H-N2 (4)), copied from the
receipts, never typed. Pass: the node is **Ready** in the inventory view within
5 minutes, `artifact_policy_approved` and `linux_smoke_current` true,
`readiness_scope: linux_microvm`. The stored state stays `Validating`; that is
the expected steady state
([M5 D](m5-lab02-installed-transition.md#d-fresh-installation-window-w2)). Then
`ATTEMPT=replay` (D.8) with release N's `vmctl`: `replayed: true`, same
`MainPID`s.

## F. Passive checks (install A running, no workload)

Open a new tunnel per sitting (M5 A, "Tunnel for W3–W5", with a new name).
Nothing in F mutates install A.

### F.1 Two node certificate renewals (LAB-22)

Node certificates live 1 h and rotate about every 45 minutes. Watch for at
least **2 h** from E.3:

```bash
for i in $(seq 1 9); do
  "$V" user nodes "${C[@]}" "${A[@]}" > "$E/nodes-watch-$i.json"; date -u +%FT%TZ >> "$E/nodes-watch.times"
  sleep 900; done
```

(`sleep` in the Mac shell; nothing is sent to lab02 by this loop.) Then, for each
hour of the watch, `node-journal.sh` with `SINCE`/`UNTIL` one hour apart.

Pass: `certificate_expires_at` for NODE advances at least twice; each advance
has a node journal rotation line in that window and no node-agent exit, restart
or revocation line in the `===SUMMARY`; the node stays Ready in every read
(heartbeat within 2 minutes). A node that leaves Ready, or an expiry that
passes without a new certificate, is a stop.

### F.2 Renewal allow-probe retry (read-only)

Run [renewal allow-probe retry](renewal-allow-probe-retry-lab.md#steps-read-only)
steps 1–5 with N = H-N3, inside the F.1 watch if the renewals overlap. Its
pass and stop rows apply unchanged. The `journalctl` read of its step 3 goes
through a read-only QGA payload, not an SSH shell: use `node-journal.sh` with
`CHALLENGE=<challenge id>` for each renewal, and record the
`qualification_probe_retry` lines from the helper section.

### F.3 Migration list and the applied ledger

The D.3b and D.3d JSON outputs are the evidence. SNP-32's part is the line for
version 26 in D.3b's `pending_migrations` and its absence from D.3d's (the
ledger now holds it with the same name and checksum). Copy the full list into
the report.

## Settlement and stop table

| Where it stopped | State | Settlement |
| --- | --- | --- |
| B.1 | Mac only | nothing on lab02; keep `$R`, never reuse a failed `out.tar` |
| B.2 | stage on lab02, maybe `extracted/` | keep; a re-delivery is a new stage `DAY` after review |
| B.3 | a candidate directory | keep it and its `build.log`; a rebuild is a new decision |
| D.1–D.2 | tool directory, maybe the route account | the tool's journal; nothing installed. Removal needs a reviewed step (CKP-02 has no T3 yet) |
| D.3–E | partial install A | **stop, keep everything**: no ad hoc removal, no retry of a mutating step. The tool's journal and receipts are the input for a teardown decision (LW14 path or a run-specific reviewed tool) |
| F | install A Ready | read-only; record and stop; the coordinator decides whether LW2 may start |

Stop conditions, in addition to the fresh-cycle list: a migration list that
differs from B.1; `prebuild_recommended: true`; any `upgrade-check` refusal; a
`SplitServicesRunning` mismatch or a process in a foreign cgroup; the node not
Ready within 5 minutes; a renewal that leaves the node not Ready; any allow-probe
stop row; a `4429 capacity` anywhere; any change of boot ID.

## G. Evidence and report

One report `docs/reports/release-n-lw1-<date>.md` with a sanitized evidence
index. It records:

- `REV_N`, the merge checks, `KEY_MODE` (H-KEY answer, verbatim), and the hashes
  of the archive, manifest, signature, companion, public key, every `bin/*`,
  `guest-bootstrap`, `build.sh` and `src.pack`; the Mac `vmctl` hash;
- both candidates' pins and the `AGENT_SHA` line (LAB-21 part);
- H-N2's four answers, the tool's `TOOL_SHA`, every receipt hash;
- both `upgrade-check` JSON outputs and the migration list (SNP-32 part);
- the service-split observation (E.2);
- node Ready, the nine `nodes` reads with `certificate_expires_at`, and the
  journal windows (LAB-22);
- the allow-probe counts of its step 5;
- parent before/after comparisons for every sitting, and `BOOT_A`.

No private key, ticket, token, password, database URL or session file goes into
the report or the repository.

## Validation of this page

This page was checked without lab access: each `path:line` citation was read
in the tree at `996f27c4` and checked with the `internal/docscheck` citation
logic; each command named here exists at the cited line or is listed as a gap.
The independent review of #766 re-read every citation and command in the tree
of `codex/network-retention-integration` at `41da46d4` (27 November), and
re-ran the citation check in a `golang:1.27.3` container. It has not been
drilled.
