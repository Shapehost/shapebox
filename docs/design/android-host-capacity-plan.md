# Android host capacity plan, template promotion and viewer choice (M6-S6)

Status: **Proposed.** This is a design for the owner and runs nothing in the lab. It is
the input to M6 decision 1 ("choose where managed Android runs") in the
[M6/M7 exit-gate audit](../reports/m6-m7-exit-gate-audit-2026-11-30.md) (slice M6-S6).
It also proposes the evidence-bound promotion that replaces the fixed
`runtime_acceptance: "pending"`, and puts the RFB-versus-scrcpy viewer choice to the
owner as a new question. Each owner decision is marked **OWNER**.

Base: `codex/network-retention-integration` at `65500b6f`. The companion tooling,
`scripts/lab/release_n_android.py` (M6-S5), is in the same PR
([tooling page](../runbooks/release-n-lab02-install-tooling.md#opt-in-android-steps-m6-s5)).

## 1. What the managed contract needs

`scripts/lab/android_managed_contract.py:11-31` gives one budget for `cycles: 2` and
`cycles: 100`. `admit()` refuses anything smaller, and
[the runbook](../runbooks/android-managed-acceptance.md) forbids lowering it.

| Resource | Contract | Derivation (`resources()`) |
| --- | --- | --- |
| vCPU | **6** | 2 runtimes × 2 vCPU, plus a 2-vCPU qualification reserve |
| Available RAM | **20,992 MiB (20.5 GiB)** | 2 × (4,096 + 2,048) for the runtimes, plus 6,144 for the reserve, plus a 2,560 margin |
| Free data space | **201,088 MiB (196.4 GiB)** | helper obligations of 172,416 MiB (two machines' disks of 24,576 each, two checkpoint stores of 3 × 16,448 each, and the reserve's 24,576), plus one failed pair (12,288) and a 16,384 margin |

The free-space figure counts only **new** space. The host must also hold the
immutable inputs, which already exist when `admit()` runs:

- the candidate (4 GiB root + 8 GiB data);
- `base.tar.gz` (≤ 1 GiB);
- the ReDroid archive (2,097,311,744 bytes);
- the kernel, the release, the node install and the OS.

**Sizing for any Android host**, rounded up:

- at least **8 vCPU**: 6 for the contract, plus the guest OS, the node, and on a
  standalone install the CP and PostgreSQL;
- **28 GiB RAM**: 20.5 GiB available, plus about 4 GiB for the OS, node, CP and
  database, plus headroom;
- a data filesystem of at least **224 GiB**. **256 GiB fully allocated** is
  recommended.

The audit's option A figure of a ≥ 300 GiB sparse disk is above this minimum.

The builder (`build-android-rootfs.sh`) also needs 24 GiB free and 6 GiB available
RAM while it runs. It admits only `agents-cloud-m0-01` and `agents-cloud-m0-02`
(`lab_identity.py`). The release-N install tool (G-N1) is pinned to lab02's hostname
and SMBIOS UUID.

## 2. The lab host's disk

The lab host is the LAN parent that runs the libvirt VMs. Its root filesystem is one
ext4 volume of 913 GiB on `nvme1n1`, and the LVM volume group has **no free
extents** ([survey](../reports/lab-host-docker-cleanup-and-virsh-survey-2026-11-19.md)).
Every lab VM disk and every other tenant (Docker volumes, `/opt` and `/home`) shares
it.

| Figure | Value | Source |
| --- | --- | --- |
| Free on 27 Nov (the low point) | about 109 GB (101.5 GiB), held there by other tenants | decisions brief **M3** at `65500b6f` (`docs/decisions-brief.md:301-303` at `65500b6f`); [M6/M7 audit](../reports/m6-m7-exit-gate-audit-2026-11-30.md) (`docs/reports/m6-m7-exit-gate-audit-2026-11-30.md:85-87`) |
| A.P pass line | about 108.43 GB (101 GiB) | the same. It is the 30 GiB floor plus lab02's remaining thin-disk growth, 76.19 GB (71 GiB) on 28 Nov ([M0/M2/M4 audit](../reports/m0-m2-m4-exit-gate-audit-2026-11-30.md) `:46-48`) |
| Free on 30 Nov | 289,520,857,088 B (269.6 GiB) available. W2‴'s A.P read `avail_gib=269.5`. Brief **M3** is now "Resolved, not decided" at about 265 GiB. The figure is volatile and not reserved | M6/M7 audit `:88-90` (`m5-lab02-purge-l-mc-2026-11-30.md:146`); `docs/decisions-brief.md:131-136,385-388` |
| lab02 `vdb` | 96 GiB sparse raw. 39.6 GiB was allocated on 19 Nov | survey `:275` |
| labci guard | refuses below 95 GiB free | `labci-README.md` (the coordinator lowered it on 28 Nov) |
| Second NVMe `nvme0n1` | 931.5 GiB, **unmounted**, NTFS (looks like a Windows install). Its contents and free space were not measured | survey `:53` |
| RAM, CPU | about 60 GiB with lab01 off; 16 cores and 32 threads | audit, "The capacity problem" |

Arithmetic for any new Android disk on the root filesystem:

- **Fully allocated, 256 GiB.** At the 30 Nov figure (269.6 GiB) it fits, but it
  leaves about 13.6 GiB. Every later A.P then needs about 101 GiB, so it fails by
  about **87 GiB**. Under the 16 November admission rule (free ≥ sparse growth +
  new full disks + 100 GiB reserve, about 427 GiB), it is short by about 157 GiB.
  At the 27 Nov low point (101.5 GiB) it would not fit at all.
- **Sparse, 256 GiB.** It is created at once, but A.P counts its remaining growth.
  The pass line rises from about 101 GiB (108 GB) to about **357 GiB (383 GB)**.
  With 269.6 GiB free, **every later A.P fails** by about 87 GiB, so every M5 and M7
  window on lab02 is blocked unless the owner approves an overcommit, as for M5-H5.
  If the Android run really writes its budget, the parent fills. QEMU's default
  `werror=enospc` then **pauses lab02 and the Android VM together** (the A.P
  runbook's `pause_on_enospc`). That is a stop for whichever lab02 window is running.

Both conclusions hold at either measured figure. The free space moved by about
160 GiB in three days because of other tenants, so no option may rely on it.

The managed run's real allocation is unmeasured. The contract counts full sizes, and
the disks and checkpoints may be sparse or reflinked inside the guest. No figure
smaller than the contract may be used before a run has measured one.

## 3. Options

Each option meets the contract. They differ in where the disk comes from, what they
share with lab02 and M7, and what new code they need.

### Option A: grow lab02

The change: 8 vCPU, 28 GiB RAM, and `vdb` grown to ≥ 300 GiB sparse, all on the root
filesystem.

| | |
| --- | --- |
| Money | none |
| Disk | +204 GiB of sparse commitment on the root filesystem: about 101 GiB of A.P pass line plus 204 GiB is above the 269.6 GiB measured on 30 Nov, so A.P fails (§2). Before it can pass, it needs more space on the parent (brief M3 is resolved only for now, and the figure is volatile) or an overcommit approval |
| Schedule | **Serial with M7.** One node holds one qualification, and lab02's node is install A's Linux node until LW14. Changing vCPU and RAM needs a domain restart, which is a D-01 "authorized changes" question, and it cannot happen while M5 W3‴–W6 or the LW windows run. Android evidence: **February 2027** (audit) |
| New code | the least. lab02's identity is already admitted by the builder, `lab_identity.py` and the G-N1 tool. A fresh Android-only install on lab02 still needs `specs --standalone-install` and a capacity re-derivation |
| Risk | the highest for M7. An ENOSPC pause or a failed resize stops lab02, which is M7's only path (LW1 → LW14). lab02's M5 recorded shape changes |

### Option B: a dedicated `lab-android` VM on the lab host

The VM: 8 vCPU, 28 GiB RAM, and a 256 GiB data disk.

- **B1: disk on the root filesystem.** The same disk problem as A (§2), and a full
  parent pauses lab02 too. Not acceptable while M7 needs lab02 and A.P.
- **B2: disk on `nvme0n1`.** Reformat the unused second NVMe as a separate libvirt
  pool, and give the VM a fully allocated 256 GiB disk there. The root filesystem
  and A.P are untouched, and about 670 GiB is left on that disk for later.

| | |
| --- | --- |
| Money | none |
| Disk | B2: none on the root filesystem. **It destroys whatever is on the NTFS partitions** (**OWNER**: is the Windows disk expendable?) |
| RAM and CPU | 16 (lab02) + 28 = 44 GiB of guests on a host with about 60 GiB. That leaves about 16 GiB for the parent and the other tenants' containers. lab01 must stay off. labci may run 4 × 8 GiB, so **labci must drop to at most one run** while an Android window runs. An unexplained lab-host reset was seen on 28 Nov under load. CPU (8 + 4 + 4 of 32 threads) is fine |
| Schedule | **parallel with M7.** VM creation and the disk are about 1 day of parent work, plus the code below. Android evidence: **mid-January 2027** if decided this week |
| New code (both B and C) | (i) the new VM's identity in `lab_identity.py` and the builder's `case`, which changes `BUILDER_SHA` in `release_n_android.py` through review; (ii) a standalone release-N install tool for a non-lab02 host. G-N1 is pinned to lab02's UUID, and a CP on lab02 is reachable only through `127.0.0.1:18443`, so the Android node needs its own CP. About 2–3 days of agent time, plus review |
| Risk | the shared host (memory pressure, a parent reboot affects lab02). Parent changes (partitioning, a libvirt pool) on a host with other tenants. The numbers are still nested-virtualization numbers |

### Option C: a rented dedicated host

An example of the class is Hetzner AX42: 8 cores and 16 threads, 64 GB DDR5 ECC, and
2 × 512 GB NVMe. **External price, not lab evidence:** Hetzner's listing on
30 Nov 2026 was **€99 a month plus a €49 one-time setup fee, excluding VAT**. It also
showed an hourly rate (€0.1586) and no minimum contract term
([product page](https://www.hetzner.com/dedicated-rootserver/ax42/), checked
30 Nov 2026). Prices change: check again at order time.

| | |
| --- | --- |
| Money | about **€150 for one month, or €250 for two** (excluding VAT, from the 30 Nov listing above), with no minimum term |
| Disk | about 475 GiB usable on RAID 1. No sharing |
| Schedule | parallel with M7. Provisioning is usually same-day; then the same code as B. Android evidence: **mid-January 2027** if decided this week |
| New code | as B, plus a host-firewall step before Docker (the G6.3 rules), and SSH-only CP access through a local forward, as lab02 does |
| Risk | it reverses brief **O3** ("keep VMs only"), so it is an **OWNER** decision. It needs the Hetzner API token (H-WIT/O2, through a secret prompt). The host has a public IP, so G6.3 ("no ADB publicly reachable") must hold on the open Internet, which is a stronger test. Lab data sits with a third party (no customer data). It needs teardown and cancellation afterwards |
| Gain | **bare metal**, the first Android numbers that are not nested (INS-18 part). No contention with lab02, labci or the other tenants |

### Not recommended

- **Any sparse overcommit of the root filesystem** (A, or B1) while lab02 carries
  M5 or M7 windows.
- **Lowering the contract.** `admit()` and the runbook forbid it.
- **Using lab01.** It is admitted as a build host, but it is retained or quarantined
  evidence with a 160 GiB sparse disk that is 126.6 GiB allocated. Using it needs
  its own retirement review.

## 4. Recommendation

1. **Option C**, rented for one or two months (about €150–250 excluding VAT). It is
   the only option that touches neither lab02 nor the shared parent. It runs in
   parallel with M7, and it gives bare-metal numbers. The owner decisions are O3
   (an exception for M6) and H-AND (the run scope naming this host).
2. If the owner prefers no spending **and** confirms that `nvme0n1` is expendable:
   **option B2**. It also requires lab01 to stay off and labci to drop to one run
   during Android windows.
3. **Option A** only as a fallback after LW14 (February). Even then, re-measure and,
   if needed, add disk space first (brief M3) rather than overcommit.

B and C need the same follow-up code, which can start before the choice: (i) the
admitted identity, and (ii) a standalone release-N install for a non-lab02 host. Two
smaller gates still fit lab02 as it is, in slot S0, in every option: AND-04
persistent cold-reopen and the single-API fixture.

## Template promotion design

**Today.** `androidruntime.TemplateLimitations()` returns
`RuntimeAcceptance: "pending"` and the statement "Runtime acceptance is pending: this
template has not yet passed a reviewed acceptance run on a managed Android node" as
fixed source values (`internal/androidruntime/disclosure.go:62-72`). No path changes them. The audit
(G6.2 (d), item 13) asks for a promotion bound to a reviewed run.

**Proposal.** Acceptance is a derived, read-only disclosure. It does not change the
template, placement or admission.

- **States.** `pending` is the default and unchanged. `lab_accepted` means a
  reviewed lab run passed. Nothing else is accepted. A revoked acceptance shows as
  `pending` again.
- **What is accepted.** The exact artifact set, not a template ID. The key is the
  artifact policy's `manifest_sha256` (helper, Firecracker, jailer, the Android
  kernel, root and data disks, and the initrd if any) together with the runtime
  shape hash. A new candidate, kernel or node agent gives a new manifest, and the
  state falls back to `pending` by construction.
- **Evidence.** An evidence bundle with two driver reports from
  [managed acceptance](../runbooks/android-managed-acceptance.md): one at
  `cycles: 2` (M6-01, -02, -03, -05; SEC-26; AND-03) and one at `cycles: 100`
  (M0-10, AND-01). Each has:
  - gate decision `pass`;
  - the same compatibility fingerprint, whose artifacts must equal the manifest;
  - the report SHA-256s listed in a reviewed evidence index under
    `docs/reports/evidence/`.

  The review is a merged report PR, as for every lab gate. The acceptance records
  its merge commit.
- **Recording.**
  - A new administrator-only, idempotent CP action:
    `POST /v1/android-acceptances`, with `manifest_sha256`, `shape_sha256`, the two
    report SHA-256s, the evidence index SHA-256 and the review merge commit.
  - Its `shapebox user android-acceptance-record` command, plus a Mac pre-check in the
    style of `release_n_android.py`. The pre-check re-hashes the bundle against the
    index and the manifest before the call.
  - The rule is the one `ApproveArtifacts` follows: an explicit administrator
    decision, never agent-supplied evidence.
  - Each record and each revocation writes an audit event.
  - It is stored in one new table (a contiguous migration), and the unique key is
    the manifest and shape.
- **Derivation.** Template discovery reports `lab_accepted` only when an unrevoked
  acceptance matches the template's policy manifest and shape, and that policy is
  itself unrevoked. Statement 6 then reads: "Managed-device runtime acceptance passed
  a reviewed lab run (2 and 100 cycles) for exactly these artifacts; this is lab
  evidence, not a service guarantee." A new `runtime_acceptance_evidence` object
  (`index_sha256`, `review_commit`, `accepted_at`) lets the UI link to the report.
- **Revocation.** An administrator can revoke the acceptance, and revoking the
  artifact policy revokes it automatically. Both fall back to `pending`.
- **Tests.** Store and API authorization (only an administrator; a viewer, an
  operator and a node are refused), idempotency and conflict, the derivation for
  each mismatch (manifest, shape, revoked policy, revoked acceptance), and the
  pre-check's refusals. The usual mutation pass as well.
  `release_n_android.py check-templates` keeps requiring `pending` until this ships
  and a run is reviewed.
- **Out of scope.** Automatic promotion from driver output; any effect on
  scheduling; GA or SLA claims; M6-04 representative apps. Those can be added later
  as a separate acceptance scope.

## Viewer: RFB or scrcpy (**OWNER**, new question)

M6-02 in the plan says "scrcpy-in-desktop phone viewing". The product instead ships a
signed native RFB viewer (`android-rfb3.8-raw-v1`,
[viewer design](../android-viewer-input.md)), and the managed runbook says "scrcpy is
not exercised" (`docs/runbooks/android-managed-acceptance.md:66`). The question is
not in the decisions brief yet.

**Question.** Accept the native RFB viewer as M6-02's phone viewer for beta, or
require scrcpy?

**Recommendation: accept RFB for beta, and add its frame rate to the limitations.**

Why RFB:

- **It is built and reviewed.** It reuses the desktop session, tickets, leases, the
  relay and noVNC in the browser. The gateway checks the signed policy and exact
  720×1280 geometry, and refuses viewer keyboard, pointer, clipboard, resize and
  extension messages. Input is a fixed allowlist of tap, swipe and keys.
- **It keeps G6.3 simple.** The guest agent runs fixed `docker exec <container>
  /system/bin/screencap -p` and `/system/bin/input` commands against the exact
  container (`internal/guestprotocol/android_display_linux.go:159,205-216`), and
  is reached over its vsock port, with **no TCP listener and no ADB endpoint**. scrcpy works by pushing `scrcpy-server` over
  ADB and streaming through an ADB-forwarded socket. That needs exactly the raw ADB
  path the product refuses (`raw_android_access_not_offered`, threat model B10), or
  a new guest-side bridge with its own review.
- **scrcpy is new work with no shown product gain** at this stage:
  - an H.264 path through the relay;
  - browser decoding (WebCodecs or WASM);
  - a pinned `scrcpy-server` in the candidate, which is a new builder input and a
    new `BUILDER_SHA`;
  - new threat-model rows and new acceptance steps.

  That is about 2–3 weeks with review, on M6's critical path.

What the owner accepts with RFB:

- frames arrive **at most once every two seconds**
  (`androiddisplay.FrameInterval = 2 * time.Second`,
  `internal/androiddisplay/display.go:16`, enforced before each capture at
  `internal/androiddisplay/rfb.go:159-177`). Each one is a full-screen raw RFB update
  decoded from a `screencap -p` PNG (`internal/guestprotocol/android_display_linux.go:159`);
- no audio, no clipboard, no text through the viewer (managed text is a separate
  action), and no multi-touch.

These must be stated to users. M6-S1, the limitations work, should add a statement
about the viewer's frame cadence. Revisit scrcpy, or a faster capture path, after
beta if the M6-S3 graphics profile (frame interval and CPU) shows RFB is not enough.

## Owner decisions, in order

1. **Android host:** option C, B2 or A (§4). Option C is recommended; it needs an O3
   exception and the Hetzner token. B2 needs a "`nvme0n1` is expendable" answer.
2. **H-AND:** the written run scope naming the chosen host, as in the
   [lab plan](../lab-evidence-plan.md).
3. **Viewer:** accept RFB for M6-02 (recommended) or require scrcpy.
4. **Promotion:** approve the design above as the mechanism behind item 13, to be
   built as its own slice.
