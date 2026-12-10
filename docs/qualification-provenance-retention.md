# Qualification provenance retention

**Status:** product change for the release after REV_S `188b31a0`. The frozen
REV_S helper on lab02 is unchanged and keeps the old behaviour.

## Problem

Each successful qualification renewal makes the root helper write one capture
to `<root workspace>/qualification-provenance/<challenge>.capture.json`. Once
the control plane accepts it, the helper also writes
`<challenge>.accepted.json`. The node renews about every 14.5 minutes.

Before this change nothing was ever deleted. `writeQualificationProvenance`
refuses a new capture once 256 exist, so after about 2.6 days
(256 × 14.5 min) a node can no longer renew. Its acceptance then lapses within
15 minutes, and every checkpoint and transition operation that needs a
current acceptance stops. The #533 review found this "capture ceiling".

## What binds a capture

Every reader of the directory, and the binding each one makes:

| Reader | Binding |
| --- | --- |
| `LookupQualificationProvenance`, `AcceptQualificationProvenance`, `LookupAcceptedQualificationProvenance` (node-agent renewal, `nodeclient/qualification_provenance.go`) | The pending challenge's capture, by challenge ID. It is the newest capture. |
| Transition target (`assembleTransitionEvidenceObserved`, `resolveTransitionProvenanceLocked`) | A capture whose acceptance is still valid (`ValidUntil` in the future), by ID or by provenance digest. |
| Transition source (same two functions) | A historical capture, by ID (`source_challenge_id`) or by `provenance_sha256`. |
| Current-helper resume retirement (`currentRetirementCapture`) | A historical capture, by `historical_provenance_sha256`. |
| Ordinary resume recovery (`pinOrdinaryRecoverySource`) | A historical capture, by `historical_provenance_sha256`. |
| Prepared transition, retirement and recovery sessions | In-memory pins taken at preparation. No later re-read. |
| CP (`machines/qualification_provenance.go`, retirement and recovery admission) | No capture list. The CP signs one acceptance per pending challenge. Historical digests reach it from the operator (`observe-qualification.sh` E.4 selection). |

All three historical bindings accept the same set of captures for a checkpoint
whose manifest is `m`:

- the lane generation is `m.source.node_generation_sha256`;
- the capture completed at or before `m.created_at`;
- it was accepted for `m.source.node_id` at or before `m.created_at + 5 s`.

Every renewal before a long-lived checkpoint satisfies these conditions.
Retaining all of them cannot be bounded, and
neither can any rule that keeps "everything a manifest could name".

## Source window

The helper now accepts a historical source only from the checkpoint's
**source window**. The window is the 2 newest captures that meet the three
conditions above, ordered by completion time with the challenge ID as a
tie-break (`qualificationSourceWindowIDs`). All four historical binding sites
call `requireQualificationSourceWindow` after their existing checks. The
operator tooling's E.4 selection is the newest candidate, so it is always the
first entry in the window. The second entry covers a selection made just before
the newest candidate's acceptance arrived. That acceptance can land up to 5 s
after the checkpoint's creation.

The window only moves forward. It can change only when a newer candidate gains
an acceptance, which pushes the oldest member out, and that can happen only
within the acceptance's 16-minute validity. A capture outside the window can
therefore never bind as a source again. This is what makes retention safe.

The window is computed without the issuer key: an acceptance counts when it is
structurally bound to its capture. Retention and binding use the same function
over the same records, so they always agree. The binding site still requires a
signed acceptance for the capture it binds. A forged acceptance (which needs
root write access to the 0700 workspace) can only push a genuine candidate out
of the window. That costs availability, never safety.

## Retention rule

`qualificationRetained` keeps:

1. the 8 newest captures (pending challenges, the current qualification, a
   margin);
2. the newest accepted capture;
3. every capture whose acceptance was valid within the last hour (possible
   transition targets);
4. the source window of **every** checkpoint manifest in every checkpoint store
   the fleet owns, whatever its ownership phase. A store directory without a
   `manifest.json` is mid-collection and cannot bind;
5. the capture of the challenge about to run.

Every other capture is superseded and unreferenced. Pruning removes it and its
acceptance, and also removes any acceptance whose capture is gone.

With checkpoints suspended along the way, the steady state is about
`8 + 1 + 6 + 2 × checkpoints` captures. The 320-renewal tests stay at 37 or
fewer with 14 checkpoints. The 256 cap stays unchanged as the backstop: it
still bounds every scan, and it is reached only with more than about 120
checkpoints of distinct creation times.

## When pruning runs

`runQualification` prunes under the fleet lock, after its capacity checks and
before it marks the lane busy. At that point no capture writer or acceptance
can run concurrently, and no reader can either, since every reader holds the
fleet lock.

Pruning is **deferred** (nothing is deleted) while any of these is in flight:

- a checkpoint publication;
- a prepared transition resume session;
- a resume retirement session;
- an ordinary recovery session.

A manifest being published, or a pin the rule cannot see, can never race the
deletion.

Any unreadable or unexpected record or manifest fails the prune, and every file
stays. A failed or deferred prune never blocks the renewal; the cap is the
backstop. Its error is joined to the run's error only when the run fails.

## Crash safety

The prune follows the scan rules from #453. It reads each record with a data
fsync and then issues one directory barrier. It then unlinks each pruned
capture before its acceptance, then the orphans, and finally issues one
directory fsync before it reports success.

Every unlink and fsync goes through the durable seam. The AST guard in
`durable_persistent_delete_seam_linux_test.go` keeps raw mutations out of
`pruneQualificationProvenance`.

Each unlink is atomic and removes only a complete, unreferenced record. An
interruption therefore leaves a valid directory, and so does a power cut that
brings a name back. The next prune finishes the work, and a surviving orphan
acceptance is removed then.

The `qualification-prune` row in the hostruntime power-loss, I/O-error and
process-death matrices checks two invariants: no kept record is ever lost,
and a reported success is durable.

## Other ceilings (not changed here)

Both ceilings below are addressed for the release after REV_S2 in
[qualification-history-retention.md](qualification-history-retention.md).
REV_S2 keeps them.

The capture ceiling was the earliest. Later ceilings of the same kind remain:

- **Qualification lane smoke journal:** each run writes an intent and a
  receipt to `<root>/qualification/operations`, and `scanJournal` refuses
  more than 2048 entries. That limit is reached after 1024 renewals, about
  10.3 days. A capture lookup verifies its receipt in that journal, so the
  journal can be trimmed only together with the captures.
- **Persistent network pool records:** `readPool` refuses more than
  5 × 1024 names in `<root>/persistent-network`. Each qualification run's
  allocation leaves three to five exclusive records there (intent, staged,
  activation intent, active, released), and nothing compacts them. Ignoring
  machine allocations, which share the pool, it fills after roughly 1000 to
  1700 runs.

Both needed their own retention design (see the link above).

## Notes for the REV_S2 review

**Shifted references.** The M5 runbook and reports cite `file:line` in the
frozen REV_S code. This change moves three of those lines (REV_S line → line
after this change):

| Reference | Cited in | After this change |
| --- | --- | --- |
| `qualification_lane.go:339` at `e0def576` (`qualificationConfigurationFits`) | `docs/runbooks/m5-lab02-installed-transition.md` lines 419 and 7433; `docs/reports/m5-lab02-disk-sizing-2026-11-19.md` lines 91 and 223 | `qualification_lane.go:346` at `ee08b836` |
| `checkpoint_transition_provenance.go:81` at `e0def576` (target `valid_until` check) | runbook line 1846 | `checkpoint_transition_provenance.go:84` at `ee08b836` |
| `hostruntime/checkpoint_transition_evidence.go:129` at `e0def576` (evidence `revalidate`) | runbook line 1848 | `hostruntime/checkpoint_transition_evidence.go:134` at `ee08b836` |

These cited lines are unchanged: `qualification_lane.go:66`, `:122`, `:139`
and `:153`; `checkpoint_transition_provenance.go:71`;
`hostruntime/checkpoint_transition_evidence.go:26`;
`checkpoint_resume_retirement_current_linux.go:127`; and
`qualification_provenance_files.go:14` and `:106`. The source-window check
comes right after the existing source checks at
`checkpoint_transition_provenance.go:71`, `hostruntime/checkpoint_transition_evidence.go:84`
and `checkpoint_resume_retirement_current_linux.go:127`. In ordinary recovery
it comes after the `capture binding` stage.

**Compatibility.** The on-disk format and the wire are unchanged. The window
reads only `source.node_id`, `source.node_generation_sha256` and `created_at`,
which REV_S manifests already carry. So a REV_S-era checkpoint resumes,
retires and transitions under this helper as long as its selected source is
in its window, and the E.4 newest-candidate selection always is. A REV_S-era
selection outside the window (one the operator made by hand, or evidence
signed under REV_S that names such a source) is refused with
`ErrRecoveryRequired`. Once a prune has run, that capture may be gone, and the
only way forward is a new E.4 selection, which lands in the window. A fresh
install has no REV_S-era checkpoints.

A helper built without this change (for example REV_T `da882443`) can read
a pruned directory and binds the same in-window sources. It never prunes,
though, so a node running it reaches the 256 cap again after about
`256 − retained` renewals.

**Install window.** After this change the next ceiling is the qualification
lane journal, at about 10.3 days of renewals (see above). The network pool
comes later for qualification alone, at three records per ordinary
allocation, but machine allocations share that pool.
