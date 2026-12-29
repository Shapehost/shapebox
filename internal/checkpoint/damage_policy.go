package checkpoint

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strconv"
	"time"
)

// CKP-10 owner decisions (docs/design/checkpoint-damaged-recovery.md §6;
// docs/decisions-brief.md S4 and S5): the periods, the tenant-visible reason
// of a class, and the D5 persistence rule. These are pure functions over a
// diagnosis. Slice S1 uses the D5 spacing to pace diagnoses and reports the
// rest to operators; S2 (fence and tenant states) and S5 (operator disposal)
// consume them. Nothing here authorizes an action.

// DamagePolicy holds the CKP-10 periods (§6 Q4, decided 2026-12-05 and
// 2026-12-06). A zero field selects its default; WithDefaults fills them and
// Valid checks the bounds. Typed damaged collection has no minimum age
// (Q4a), so it has no field.
type DamagePolicy struct {
	// OperatorDisposalMinAgeSeconds is how long a fenced damaged checkpoint
	// is kept before an operator disposal may run (Q4a): 7 days.
	OperatorDisposalMinAgeSeconds int64 `json:"operator_disposal_min_age_seconds,omitempty"`
	// ForensicHoldSeconds keeps D4 and D7 bytes in a root-only forensic
	// hold before a second plan may unlink them (Q4b): 30 days.
	ForensicHoldSeconds int64 `json:"forensic_hold_seconds,omitempty"`
	// OperatorPlanExpirySeconds bounds an operator disposal plan (Q4c):
	// 15 minutes.
	OperatorPlanExpirySeconds int64 `json:"operator_plan_expiry_seconds,omitempty"`
	// RecordRetentionSeconds is the minimum time diagnoses, plans and
	// receipts are kept (Q4d): at least 1 year, and for the life of the
	// machine row. Nothing prunes them today; any later pruning must keep
	// at least this long.
	RecordRetentionSeconds int64 `json:"record_retention_seconds,omitempty"`
	// D5Diagnoses and D5SpacingSeconds make a read failure persistent
	// (Q4e, decided 2026-12-06): 3 diagnoses at least 10 minutes apart. The
	// control plane also records at most one diagnosis per checkpoint per
	// spacing.
	D5Diagnoses      int   `json:"d5_diagnoses,omitempty"`
	D5SpacingSeconds int64 `json:"d5_spacing_seconds,omitempty"`
}

const (
	damageDay = 24 * 60 * 60

	DefaultOperatorDisposalMinAgeSeconds = 7 * damageDay
	DefaultForensicHoldSeconds           = 30 * damageDay
	DefaultOperatorPlanExpirySeconds     = 15 * 60
	DefaultRecordRetentionSeconds        = 365 * damageDay
	DefaultD5Diagnoses                   = 3
	DefaultD5SpacingSeconds              = 10 * 60
)

// DefaultDamagePolicy is the owner's decided policy.
func DefaultDamagePolicy() DamagePolicy {
	return DamagePolicy{}.WithDefaults()
}

// WithDefaults returns p with every zero field set to its default.
func (p DamagePolicy) WithDefaults() DamagePolicy {
	set := func(v *int64, d int64) {
		if *v == 0 {
			*v = d
		}
	}
	set(&p.OperatorDisposalMinAgeSeconds, DefaultOperatorDisposalMinAgeSeconds)
	set(&p.ForensicHoldSeconds, DefaultForensicHoldSeconds)
	set(&p.OperatorPlanExpirySeconds, DefaultOperatorPlanExpirySeconds)
	set(&p.RecordRetentionSeconds, DefaultRecordRetentionSeconds)
	set(&p.D5SpacingSeconds, DefaultD5SpacingSeconds)
	if p.D5Diagnoses == 0 {
		p.D5Diagnoses = DefaultD5Diagnoses
	}
	return p
}

// Valid checks every field against its bounds. The owner's decided values
// are floors, not just defaults (CKP-10 S2; rv988): configuration may make a
// period safer, never weaker. An operator disposal waits at least 7 days, a
// forensic hold lasts at least 30 days, records are kept at least 1 year,
// and a read failure is persistent only after at least 3 diagnoses at least
// 10 minutes apart. A plan is the one period where shorter is safer: the
// decided 15 minutes is its ceiling.
func (p DamagePolicy) Valid() bool {
	in := func(v, lo, hi int64) bool { return v >= lo && v <= hi }
	return in(p.OperatorDisposalMinAgeSeconds, DefaultOperatorDisposalMinAgeSeconds, 90*damageDay) &&
		in(p.ForensicHoldSeconds, DefaultForensicHoldSeconds, 365*damageDay) &&
		in(p.OperatorPlanExpirySeconds, 60, DefaultOperatorPlanExpirySeconds) &&
		in(p.RecordRetentionSeconds, DefaultRecordRetentionSeconds, 10*365*damageDay) &&
		in(int64(p.D5Diagnoses), DefaultD5Diagnoses, 10) &&
		in(p.D5SpacingSeconds, DefaultD5SpacingSeconds, damageDay)
}

// D5Spacing is D5SpacingSeconds as a duration.
func (p DamagePolicy) D5Spacing() time.Duration {
	return time.Duration(p.D5SpacingSeconds) * time.Second
}

// Tenant-visible reasons (§4.3, Q1 decided 2026-12-05). They never carry a
// host path, an inode, errno text or a CKP-12 message.
const (
	DamageReasonArtifactDamaged    = "artifact_damaged"
	DamageReasonArtifactMissing    = "artifact_missing"
	DamageReasonArtifactUnreadable = "artifact_unreadable"
	DamageReasonLegacyCheckpoint   = "legacy_checkpoint"
	DamageReasonIntegritySuspect   = "integrity_suspect"
	// DamageReasonOldBootCheckpoint is reserved for the old-boot slice,
	// which Q6 defers until the reboot contract review; nothing produces it.
	DamageReasonOldBootCheckpoint = "old_boot_checkpoint"
)

// Recovery sources a cold restart could use (§2.3).
const (
	DamageSourceOwnerDisks      = "owner_disks"
	DamageSourceCheckpointDisks = "checkpoint_disks"
)

// DamageTenantNotice is what S2 shows the tenant for a damaged checkpoint:
// the class-level reason and whether disk data is preserved (an authentic
// disk pair exists). The disposal receipt hash is added by S5's event.
type DamageTenantNotice struct {
	Reason            string `json:"reason"`
	DiskDataPreserved bool   `json:"disk_data_preserved"`
}

// DamageTenantReason maps a class to its tenant-visible reason. An intact
// diagnosis has none. A damaged ownership journal (unclassified, Q10)
// and an extra unexplained name are reported as integrity_suspect, the
// stronger signal.
func DamageTenantReason(d DamageDiagnosis) (string, bool) {
	switch d.Class {
	case DamageD1, DamageD2:
		return DamageReasonArtifactDamaged, true
	case DamageD3:
		for _, o := range d.Objects[:5] {
			if o.State == ObjectMissing {
				return DamageReasonArtifactMissing, true
			}
		}
		return DamageReasonIntegritySuspect, true
	case DamageD5:
		return DamageReasonArtifactUnreadable, true
	case DamageD6:
		return DamageReasonLegacyCheckpoint, true
	case DamageD4, DamageD7, DamageUnclassified:
		return DamageReasonIntegritySuspect, true
	}
	return "", false
}

// DamageRecoverySource names the first disk pair §2.3 lets a cold restart
// use, or "" when none is authentic:
//   - the source owner's retained pair when both disks match the manifest
//     (Q8, decided 2026-12-06: a content match is enough for existing
//     checkpoints). Q5 keeps this path open for D4 and D7;
//   - otherwise the checkpoint copy's root and data, only when both were
//     read intact and the class is not a tamper signal (D4, D7) or
//     unclassified. For D6 the content alone authenticates them (Q8).
//
// It is an observation for the tenant notice. S3 re-checks the pair under
// the fence before any clone, and requires a D5 to be persistent.
func DamageRecoverySource(d DamageDiagnosis) string {
	switch d.Class {
	case DamageIntact, DamageUnclassified:
		return ""
	}
	if d.SourceRoot.Status == SourceDiskMatches && d.SourceData.Status == SourceDiskMatches {
		return DamageSourceOwnerDisks
	}
	switch d.Class {
	case DamageD4, DamageD7:
		return ""
	}
	if d.Objects[0].State == ObjectIntact && d.Objects[1].State == ObjectIntact {
		return DamageSourceCheckpointDisks
	}
	return ""
}

// DamageTenantNoticeFor is the notice of a damaged diagnosis; ok is false for
// an intact one.
func DamageTenantNoticeFor(d DamageDiagnosis) (DamageTenantNotice, bool) {
	reason, ok := DamageTenantReason(d)
	if !ok {
		return DamageTenantNotice{}, false
	}
	return DamageTenantNotice{Reason: reason, DiskDataPreserved: DamageRecoverySource(d) != ""}, true
}

// damageUnreadableSignature is the set of unreadable publication objects of
// a D5 diagnosis with their errno classes, or "" when the diagnosis is not
// a D5.
func damageUnreadableSignature(d DamageDiagnosis) string {
	if d.Class != DamageD5 {
		return ""
	}
	sig := ""
	for _, o := range d.Objects[:5] {
		if o.State == ObjectUnreadable {
			sig += o.Name + ":" + strconv.Itoa(o.Errno) + ";"
		}
	}
	return sig
}

// DamageD5Persistent applies the Q4e rule to the diagnoses of one checkpoint
// (any order): the newest diagnosis is a D5, and a run of consecutive
// diagnoses ending with it reports unreadable for exactly the same objects
// with the same errno classes and holds at least p.D5Diagnoses diagnoses each
// at least p.D5Spacing after the one before. A diagnosis of another class or
// signature, trigger or ownership ends the run, so a transient fault that heals is never
// persistent. Diagnoses of another checkpoint or manifest make it false.
func DamageD5Persistent(diagnoses []DamageDiagnosis, p DamagePolicy) bool {
	if !p.Valid() || len(diagnoses) == 0 {
		return false
	}
	sorted := append([]DamageDiagnosis(nil), diagnoses...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].ObservedAt.Before(sorted[j].ObservedAt) })
	newest := sorted[len(sorted)-1]
	for _, d := range sorted {
		if d.CheckpointID != newest.CheckpointID || d.ManifestSHA256 != newest.ManifestSHA256 {
			return false
		}
	}
	sig := damageUnreadableSignature(newest)
	if sig == "" {
		return false
	}
	count, last := 1, newest.ObservedAt
	for i := len(sorted) - 2; i >= 0 && count < p.D5Diagnoses; i-- {
		d := sorted[i]
		if d.Trigger != newest.Trigger || d.OwnershipPhase != newest.OwnershipPhase ||
			d.OwnershipRevision != newest.OwnershipRevision || damageUnreadableSignature(d) != sig {
			break
		}
		if last.Sub(d.ObservedAt) >= p.D5Spacing() {
			count++
			last = d.ObservedAt
		}
	}
	return count >= p.D5Diagnoses
}

// DamagePreclaimOwnership checks the ownership required to issue or
// complete a resume fence. Other phases remain readable as diagnoses.
// The helper must still repeat the observation under the lifecycle lock.
func DamagePreclaimOwnership(d DamageDiagnosis) bool {
	return d.Trigger == DamageTriggerResumePreclaim && d.Objects[6].State == ObjectIntact &&
		d.OwnershipPhase == "source_exited" && d.OwnershipRevision == 1
}

// DamageJournalHold identifies the Q10 operator-only hold without changing
// the class or hash of a v1 diagnosis. It grants no disposal authority.
func DamageJournalHold(d DamageDiagnosis) bool {
	return d.Class == DamageUnclassified && d.Objects[6].State != ObjectIntact && d.Valid()
}

// DamageFenceable reports whether a damage fence (S2, §2.2) may act on d: a
// valid diagnosis of a damage class. An intact checkpoint has nothing to
// fence. A damaged ownership journal stays on a separate operator-only
// hold (Q10) because the fence cannot prove the ownership phase.
func DamageFenceable(d DamageDiagnosis) bool {
	switch d.Class {
	case DamageIntact, DamageUnclassified:
		return false
	}
	return d.Valid()
}

// DamageOperatorDisposal reports whether the held bytes of a fenced d wait for
// a platform operator (§3.2, §5.1 item 2) rather than the typed damaged
// collection (S4): the tamper-signal classes D4 and D7, legacy D6, and a D3
// with an unexplained foreign name.
func DamageOperatorDisposal(d DamageDiagnosis) bool {
	switch d.Class {
	case DamageD4, DamageD6, DamageD7:
		return true
	case DamageD3:
		return len(d.Directory.Foreign) > 0
	}
	return false
}

// SameDamageObservations reports whether a and b observed exactly the same
// checkpoint, pin, trigger, objects, directory, source pair, ownership and
// class: everything but the time of observation (§2.2 step 2). Both must be
// valid.
func SameDamageObservations(a, b DamageDiagnosis) bool {
	if !a.Valid() || !b.Valid() {
		return false
	}
	a.ObservedAt, b.ObservedAt = time.Time{}, time.Time{}
	x, e1 := json.Marshal(a)
	y, e2 := json.Marshal(b)
	return e1 == nil && e2 == nil && bytes.Equal(x, y)
}

// DamageRecoverySourceForManifest checks the evidence behind the source
// reported to the control plane. An empty source with ok=true means there
// is no usable pair. A contradiction in a proposed fallback is an invalid
// report, never a reason to declare the disks lost. This does not authorize
// a boot or replace hashing pinned descriptors under a completed fence.
func DamageRecoverySourceForManifest(d DamageDiagnosis, m Manifest) (string, bool) {
	if !d.Valid() || !m.Valid() || d.CheckpointID != m.CheckpointID || d.ManifestSHA256 != m.SHA256() {
		return "", false
	}
	source := DamageRecoverySource(d)
	if source != DamageSourceCheckpointDisks {
		return source, true
	}
	published := d.Objects[5].State == ObjectIntact
	var first ObjectIdentity
	for i, a := range []Artifact{m.Artifacts.Root, m.Artifacts.Data} {
		o := d.Objects[i]
		id := *o.Observed // Valid requires an observation for ObjectIntact.
		// The helper runs as root. The control plane may have a different UID.
		if id.Device == 0 || id.Mode != damageModeRegular|0600 || id.UID != 0 || id.Links != 1 || id.Bytes != a.Bytes || id.SHA256 != a.SHA256 {
			return "", false
		}
		if published {
			id.MTimeNS = 0
			if id != o.Expected {
				return "", false
			}
		} else if o.Expected != (ObjectIdentity{Bytes: a.Bytes, SHA256: a.SHA256}) {
			return "", false
		}
		if i == 0 {
			first = id
			continue
		}
		if first.Device == id.Device && first.Inode == id.Inode {
			return "", false
		}
		if published && (first.Device != id.Device || first.GID != id.GID) {
			return "", false
		}
	}
	return source, true
}

// DamageSourceExitMatches binds the observed canonical ownership journal
// to the actual suspend receipt even when the publication manifest on disk
// could not be decoded. Only revision one is eligible for this recovery.
func DamageSourceExitMatches(d DamageDiagnosis, m Manifest, exit ExitProof) bool {
	return DamagePreclaimOwnership(d) && damageJournalExitMatches(d, m, exit)
}

// CleanupDamageSourceExitMatches checks an unclaimed publication against
// its original suspend receipt. A cleanup observation cannot stand in for
// a preclaim diagnosis, even when both refer to the same journal.
func CleanupDamageSourceExitMatches(d DamageDiagnosis, m Manifest, exit ExitProof) bool {
	return d.Trigger == DamageTriggerCleanup && d.Objects[6].State == ObjectIntact &&
		d.OwnershipPhase == "source_exited" && d.OwnershipRevision == 1 && damageJournalExitMatches(d, m, exit)
}

func damageJournalExitMatches(d DamageDiagnosis, m Manifest, exit ExitProof) bool {
	if !d.Valid() || !m.Valid() || d.CheckpointID != m.CheckpointID || d.ManifestSHA256 != m.SHA256() {
		return false
	}
	o := Ownership{Version: 1, CheckpointID: m.CheckpointID, ManifestSHA256: d.ManifestSHA256, Revision: 1, Phase: "source_exited", SourceExit: &exit}
	if !o.valid(m) {
		return false
	}
	raw, err := json.Marshal(o)
	if err != nil {
		return false
	}
	raw = append(raw, '\n')
	sum := sha256.Sum256(raw)
	observed := d.Objects[6].Observed
	return observed != nil && observed.Bytes == int64(len(raw)) && observed.SHA256 == hex.EncodeToString(sum[:])
}
