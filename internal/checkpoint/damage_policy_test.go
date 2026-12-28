package checkpoint

import (
	"strings"
	"testing"
	"time"
)

// The owner's decided periods (§6 Q4, 2026-12-05; Q4e 2026-12-06) are the
// defaults and the floors (S2): a zero field keeps its default, a value that
// weakens a decided period is refused, and so is one outside the bounds.
func TestDamagePolicyDefaultsAreTheDecidedPeriods(t *testing.T) {
	p := DefaultDamagePolicy()
	want := DamagePolicy{OperatorDisposalMinAgeSeconds: 7 * 86400, ForensicHoldSeconds: 30 * 86400, OperatorPlanExpirySeconds: 15 * 60, RecordRetentionSeconds: 365 * 86400, D5Diagnoses: 3, D5SpacingSeconds: 600}
	if p != want || !p.Valid() || p.D5Spacing() != 10*time.Minute {
		t.Fatalf("%+v", p)
	}
	if (DamagePolicy{ForensicHoldSeconds: 60 * 86400}).WithDefaults() != (DamagePolicy{OperatorDisposalMinAgeSeconds: 7 * 86400, ForensicHoldSeconds: 60 * 86400, OperatorPlanExpirySeconds: 15 * 60, RecordRetentionSeconds: 365 * 86400, D5Diagnoses: 3, D5SpacingSeconds: 600}) {
		t.Fatal("a set field was overwritten")
	}
	for name, change := range map[string]func(*DamagePolicy){
		"disposal under 7 days":     func(p *DamagePolicy) { p.OperatorDisposalMinAgeSeconds = 7*86400 - 1 },
		"disposal one day":          func(p *DamagePolicy) { p.OperatorDisposalMinAgeSeconds = 86400 },
		"disposal over 90 days":     func(p *DamagePolicy) { p.OperatorDisposalMinAgeSeconds = 90*86400 + 1 },
		"hold under 30 days":        func(p *DamagePolicy) { p.ForensicHoldSeconds = 30*86400 - 1 },
		"hold one day":              func(p *DamagePolicy) { p.ForensicHoldSeconds = 86400 },
		"hold over a year":          func(p *DamagePolicy) { p.ForensicHoldSeconds = 365*86400 + 1 },
		"plan under a minute":       func(p *DamagePolicy) { p.OperatorPlanExpirySeconds = 59 },
		"plan over 15 minutes":      func(p *DamagePolicy) { p.OperatorPlanExpirySeconds = 15*60 + 1 },
		"plan one hour":             func(p *DamagePolicy) { p.OperatorPlanExpirySeconds = 3600 },
		"records under a year":      func(p *DamagePolicy) { p.RecordRetentionSeconds = 365*86400 - 1 },
		"records over ten years":    func(p *DamagePolicy) { p.RecordRetentionSeconds = 3650*86400 + 1 },
		"one diagnosis":             func(p *DamagePolicy) { p.D5Diagnoses = 1 },
		"two diagnoses":             func(p *DamagePolicy) { p.D5Diagnoses = 2 },
		"eleven diagnoses":          func(p *DamagePolicy) { p.D5Diagnoses = 11 },
		"spacing under 10 minutes":  func(p *DamagePolicy) { p.D5SpacingSeconds = 10*60 - 1 },
		"spacing one minute":        func(p *DamagePolicy) { p.D5SpacingSeconds = 60 },
		"spacing over a day":        func(p *DamagePolicy) { p.D5SpacingSeconds = 86401 },
		"negative disposal minimum": func(p *DamagePolicy) { p.OperatorDisposalMinAgeSeconds = -1 },
	} {
		p := DefaultDamagePolicy()
		change(&p)
		if p.Valid() || p.WithDefaults().Valid() {
			t.Error(name, "accepted")
		}
	}
	for name, change := range map[string]func(*DamagePolicy){
		"disposal 7 days":      func(p *DamagePolicy) { p.OperatorDisposalMinAgeSeconds = 7 * 86400 },
		"disposal 90 days":     func(p *DamagePolicy) { p.OperatorDisposalMinAgeSeconds = 90 * 86400 },
		"records ten years":    func(p *DamagePolicy) { p.RecordRetentionSeconds = 3650 * 86400 },
		"three diagnoses":      func(p *DamagePolicy) { p.D5Diagnoses = 3 },
		"ten diagnoses":        func(p *DamagePolicy) { p.D5Diagnoses = 10 },
		"spacing ten minutes":  func(p *DamagePolicy) { p.D5SpacingSeconds = 600 },
		"spacing one day":      func(p *DamagePolicy) { p.D5SpacingSeconds = 86400 },
		"plan one minute":      func(p *DamagePolicy) { p.OperatorPlanExpirySeconds = 60 },
		"plan 15 minutes":      func(p *DamagePolicy) { p.OperatorPlanExpirySeconds = 15 * 60 },
		"hold one year":        func(p *DamagePolicy) { p.ForensicHoldSeconds = 365 * 86400 },
		"hold 30 days":         func(p *DamagePolicy) { p.ForensicHoldSeconds = 30 * 86400 },
		"records exactly year": func(p *DamagePolicy) { p.RecordRetentionSeconds = 365 * 86400 },
	} {
		p := DefaultDamagePolicy()
		change(&p)
		if !p.Valid() {
			t.Error(name, "refused")
		}
	}
}

// damageFixture is a valid diagnosis of class-deriving states with the
// given source statuses.
func damageFixture(t *testing.T, states map[string]string, dir DirectoryObservation, root, data string) DamageDiagnosis {
	t.Helper()
	objects := damageObjects(states)
	for i := range objects {
		switch objects[i].State {
		case ObjectMissing:
		case ObjectUnreadable:
			objects[i].Errno = 5
		default:
			objects[i].Observed = &ObjectIdentity{Device: 1, Inode: uint64(10 + i), Bytes: 4096, Mode: 0100600, Links: 1, SHA256: strings.Repeat("c", 64)}
		}
	}
	source := func(s string) SourceDiskObservation {
		if s == SourceDiskUnreadable {
			return SourceDiskObservation{Status: s, Errno: 5}
		}
		return SourceDiskObservation{Status: s}
	}
	d := DamageDiagnosis{Version: 1, CheckpointID: strings.Repeat("a", 32), ManifestSHA256: strings.Repeat("b", 64), Trigger: DamageTriggerResumePreclaim, Objects: objects, Directory: dir, SourceRoot: source(root), SourceData: source(data), OwnershipPhase: "source_exited", OwnershipRevision: 1, ObservedAt: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)}
	d.Class = DeriveDamageClass(d.Objects, d.Directory)
	if !d.Valid() {
		t.Fatalf("invalid fixture %+v", d)
	}
	return d
}

// Q1: each class maps to its class-level reason, and the notice says whether
// disk data is preserved: an authentic source pair (any class, Q5 and Q8),
// or the checkpoint's own intact root and data for a class that is not a
// tamper signal.
func TestDamageTenantNoticePerClass(t *testing.T) {
	m, d := SourceDiskMatches, SourceDiskDiffers
	foreign := DirectoryObservation{Foreign: []string{strings.Repeat("f", 64)}}
	cases := []struct {
		name     string
		states   map[string]string
		dir      DirectoryObservation
		root     string
		reason   string
		source   string
		notice   bool
		preserve bool
	}{
		{"intact", nil, DirectoryObservation{}, m, "", "", false, false},
		{"d1 source pair", map[string]string{MemoryFileName: ObjectDigestMismatch}, DirectoryObservation{}, m, DamageReasonArtifactDamaged, DamageSourceOwnerDisks, true, true},
		{"d1 checkpoint pair", map[string]string{MemoryFileName: ObjectDigestMismatch}, DirectoryObservation{}, d, DamageReasonArtifactDamaged, DamageSourceCheckpointDisks, true, true},
		{"d2 root, source matches", map[string]string{RootFileName: ObjectDigestMismatch}, DirectoryObservation{}, m, DamageReasonArtifactDamaged, DamageSourceOwnerDisks, true, true},
		{"d2 root, source differs: lost", map[string]string{RootFileName: ObjectDigestMismatch}, DirectoryObservation{}, d, DamageReasonArtifactDamaged, "", true, false},
		{"d3 missing data", map[string]string{DataFileName: ObjectMissing}, DirectoryObservation{}, d, DamageReasonArtifactMissing, "", true, false},
		{"d3 missing state keeps pair", map[string]string{StateFileName: ObjectMissing}, DirectoryObservation{}, d, DamageReasonArtifactMissing, DamageSourceCheckpointDisks, true, true},
		{"d3 foreign name only", nil, foreign, d, DamageReasonIntegritySuspect, DamageSourceCheckpointDisks, true, true},
		{"d4 checkpoint pair refused", map[string]string{StateFileName: ObjectSubstituted}, DirectoryObservation{}, d, DamageReasonIntegritySuspect, "", true, false},
		{"d4 source pair allowed (Q5)", map[string]string{StateFileName: ObjectSubstituted}, DirectoryObservation{}, m, DamageReasonIntegritySuspect, DamageSourceOwnerDisks, true, true},
		{"d5 unreadable memory", map[string]string{MemoryFileName: ObjectUnreadable}, DirectoryObservation{}, d, DamageReasonArtifactUnreadable, DamageSourceCheckpointDisks, true, true},
		{"d5 unreadable root", map[string]string{RootFileName: ObjectUnreadable}, DirectoryObservation{}, d, DamageReasonArtifactUnreadable, "", true, false},
		{"d6 content authenticates (Q8)", map[string]string{ProvenanceObjectName: ObjectMissing}, DirectoryObservation{}, d, DamageReasonLegacyCheckpoint, DamageSourceCheckpointDisks, true, true},
		{"d7 checkpoint pair refused", map[string]string{ProvenanceObjectName: ObjectDigestMismatch}, DirectoryObservation{}, d, DamageReasonIntegritySuspect, "", true, false},
		{"d7 source pair allowed (Q5)", map[string]string{ProvenanceObjectName: ObjectDigestMismatch}, DirectoryObservation{}, m, DamageReasonIntegritySuspect, DamageSourceOwnerDisks, true, true},
		{"unclassified has no path", map[string]string{OwnershipObjectName: ObjectDigestMismatch}, DirectoryObservation{}, m, DamageReasonIntegritySuspect, "", true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			x := damageFixture(t, c.states, c.dir, c.root, c.root)
			if c.name == "unclassified has no path" {
				x.OwnershipPhase, x.OwnershipRevision = "", 0
			}
			reason, ok := DamageTenantReason(x)
			if reason != c.reason || ok != c.notice {
				t.Fatalf("reason %q %v", reason, ok)
			}
			if got := DamageRecoverySource(x); got != c.source {
				t.Fatalf("source %q, want %q", got, c.source)
			}
			n, ok := DamageTenantNoticeFor(x)
			if ok != c.notice || n.Reason != c.reason || n.DiskDataPreserved != c.preserve {
				t.Fatalf("notice %+v %v", n, ok)
			}
		})
	}
	// One matching source disk is not a pair.
	x := damageFixture(t, map[string]string{RootFileName: ObjectDigestMismatch}, DirectoryObservation{}, m, d)
	if DamageRecoverySource(x) != "" {
		t.Fatal("half a source pair authenticated")
	}
	// The reserved old-boot reason is produced by nothing (Q6).
	for _, class := range []string{DamageIntact, DamageD1, DamageD2, DamageD3, DamageD4, DamageD5, DamageD6, DamageD7, DamageUnclassified} {
		if r, _ := DamageTenantReason(DamageDiagnosis{Class: class, Objects: damageObjects(nil)}); r == DamageReasonOldBootCheckpoint {
			t.Fatal("old-boot reason produced")
		}
	}
}

// Q4e: a read failure is persistent only after D5Diagnoses consecutive
// diagnoses of the same unreadable objects and errno classes, each at least
// D5Spacing after the previous one.
func TestDamageD5Persistence(t *testing.T) {
	p := DefaultDamagePolicy()
	base := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	d5 := func(t *testing.T, at time.Duration, errno int, names ...string) DamageDiagnosis {
		states := map[string]string{}
		for _, n := range names {
			states[n] = ObjectUnreadable
		}
		x := damageFixture(t, states, DirectoryObservation{}, SourceDiskMatches, SourceDiskMatches)
		for i := range x.Objects {
			if x.Objects[i].State == ObjectUnreadable {
				x.Objects[i].Errno = errno
			}
		}
		x.ObservedAt = base.Add(at)
		return x
	}
	other := func(t *testing.T, at time.Duration) DamageDiagnosis {
		x := damageFixture(t, map[string]string{MemoryFileName: ObjectDigestMismatch}, DirectoryObservation{}, SourceDiskMatches, SourceDiskMatches)
		x.ObservedAt = base.Add(at)
		return x
	}
	ten := 10 * time.Minute
	cases := []struct {
		name string
		in   func(t *testing.T) []DamageDiagnosis
		want bool
	}{
		{"three spaced", func(t *testing.T) []DamageDiagnosis {
			return []DamageDiagnosis{d5(t, 0, 5, DataFileName), d5(t, ten, 5, DataFileName), d5(t, 2*ten, 5, DataFileName)}
		}, true},
		{"any order", func(t *testing.T) []DamageDiagnosis {
			return []DamageDiagnosis{d5(t, 2*ten, 5, DataFileName), d5(t, 0, 5, DataFileName), d5(t, ten, 5, DataFileName)}
		}, true},
		{"two", func(t *testing.T) []DamageDiagnosis {
			return []DamageDiagnosis{d5(t, 0, 5, DataFileName), d5(t, ten, 5, DataFileName)}
		}, false},
		{"three too close", func(t *testing.T) []DamageDiagnosis {
			return []DamageDiagnosis{d5(t, 0, 5, DataFileName), d5(t, ten, 5, DataFileName), d5(t, 2*ten-time.Second, 5, DataFileName)}
		}, false},
		{"close ones skipped", func(t *testing.T) []DamageDiagnosis {
			return []DamageDiagnosis{d5(t, 0, 5, DataFileName), d5(t, time.Minute, 5, DataFileName), d5(t, ten, 5, DataFileName), d5(t, 2*ten, 5, DataFileName)}
		}, true},
		{"ownership changed", func(t *testing.T) []DamageDiagnosis {
			x := d5(t, ten, 5, DataFileName)
			x.OwnershipPhase, x.OwnershipRevision = "resume_claimed", 2
			return []DamageDiagnosis{d5(t, 0, 5, DataFileName), x, d5(t, 2*ten, 5, DataFileName)}
		}, false},
		{"other trigger", func(t *testing.T) []DamageDiagnosis {
			x := d5(t, ten, 5, DataFileName)
			x.Trigger = DamageTriggerCleanup
			return []DamageDiagnosis{d5(t, 0, 5, DataFileName), x, d5(t, 2*ten, 5, DataFileName)}
		}, false},
		{"other errno", func(t *testing.T) []DamageDiagnosis {
			return []DamageDiagnosis{d5(t, 0, 61, DataFileName), d5(t, ten, 5, DataFileName), d5(t, 2*ten, 5, DataFileName)}
		}, false},
		{"other object", func(t *testing.T) []DamageDiagnosis {
			return []DamageDiagnosis{d5(t, 0, 5, RootFileName), d5(t, ten, 5, DataFileName), d5(t, 2*ten, 5, DataFileName)}
		}, false},
		{"healed in between", func(t *testing.T) []DamageDiagnosis {
			return []DamageDiagnosis{d5(t, 0, 5, DataFileName), other(t, ten), d5(t, 2*ten, 5, DataFileName), d5(t, 3*ten, 5, DataFileName)}
		}, false},
		{"newest healed", func(t *testing.T) []DamageDiagnosis {
			return []DamageDiagnosis{d5(t, 0, 5, DataFileName), d5(t, ten, 5, DataFileName), d5(t, 2*ten, 5, DataFileName), other(t, 3*ten)}
		}, false},
		{"older run before a heal still counts after", func(t *testing.T) []DamageDiagnosis {
			return []DamageDiagnosis{other(t, 0), d5(t, ten, 5, DataFileName), d5(t, 2*ten, 5, DataFileName), d5(t, 3*ten, 5, DataFileName)}
		}, true},
		{"another checkpoint", func(t *testing.T) []DamageDiagnosis {
			x := d5(t, 0, 5, DataFileName)
			x.CheckpointID = strings.Repeat("c", 32)
			return []DamageDiagnosis{x, d5(t, ten, 5, DataFileName), d5(t, 2*ten, 5, DataFileName)}
		}, false},
		{"none", func(t *testing.T) []DamageDiagnosis { return nil }, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := DamageD5Persistent(c.in(t), p); got != c.want {
				t.Fatalf("persistent %v, want %v", got, c.want)
			}
		})
	}
	four := p
	four.D5Diagnoses = 4
	if DamageD5Persistent([]DamageDiagnosis{d5(t, 0, 5, DataFileName), d5(t, ten, 5, DataFileName), d5(t, 2*ten, 5, DataFileName)}, four) {
		t.Fatal("configured count ignored")
	}
	if !DamageD5Persistent([]DamageDiagnosis{d5(t, 0, 5, DataFileName), d5(t, ten, 5, DataFileName), d5(t, 2*ten, 5, DataFileName), d5(t, 3*ten, 5, DataFileName)}, four) {
		t.Fatal("configured count not met by four")
	}
	two := p
	two.D5Diagnoses = 2
	if DamageD5Persistent([]DamageDiagnosis{d5(t, 0, 5, DataFileName), d5(t, ten, 5, DataFileName)}, two) {
		t.Fatal("a count under the decided floor was applied")
	}
	if DamageD5Persistent([]DamageDiagnosis{d5(t, 0, 5, DataFileName), d5(t, ten, 5, DataFileName), d5(t, 2*ten, 5, DataFileName)}, DamagePolicy{}) {
		t.Fatal("invalid policy accepted")
	}
}

func TestDamageJournalHold(t *testing.T) {
	for _, state := range []string{ObjectMissing, ObjectUnreadable, ObjectDigestMismatch, ObjectMetadataChanged, ObjectSubstituted} {
		t.Run(state, func(t *testing.T) {
			d := damageFixture(t, map[string]string{OwnershipObjectName: state, ProvenanceObjectName: ObjectDigestMismatch}, DirectoryObservation{}, SourceDiskMatches, SourceDiskMatches)
			d.OwnershipPhase, d.OwnershipRevision = "", 0
			if !DamageJournalHold(d) || DamageFenceable(d) || DamageOperatorDisposal(d) || DamageRecoverySource(d) != "" {
				t.Fatal("journal damage must take precedence over D7 and matching disks")
			}
		})
	}
	d := damageFixture(t, map[string]string{ProvenanceObjectName: ObjectDigestMismatch}, DirectoryObservation{}, SourceDiskMatches, SourceDiskMatches)
	if DamageJournalHold(d) || !DamageOperatorDisposal(d) {
		t.Fatal("provenance damage alone must retain D7 policy")
	}
}

func TestDamagePreclaimOwnership(t *testing.T) {
	for _, name := range []string{"current", "claimed", "revision", "missing", "damaged", "cleanup"} {
		t.Run(name, func(t *testing.T) {
			d := damageFixture(t, map[string]string{MemoryFileName: ObjectDigestMismatch}, DirectoryObservation{}, SourceDiskMatches, SourceDiskMatches)
			switch name {
			case "claimed":
				d.OwnershipPhase = "resume_claimed"
			case "revision":
				d.OwnershipRevision++
			case "missing":
				d.OwnershipPhase, d.OwnershipRevision = "", 0
			case "damaged":
				d.Objects[6].State = ObjectDigestMismatch
				d.Class = DamageUnclassified
			case "cleanup":
				d.Trigger = DamageTriggerCleanup
			}
			if !d.Valid() || DamagePreclaimOwnership(d) != (name == "current") {
				t.Fatal("unexpected preclaim ownership", name)
			}
		})
	}
}

// S2: which diagnoses a fence may act on, which classes wait for an
// operator, and that a re-run diagnosis is compared on everything but time.
func TestDamageFenceableAndOperatorClasses(t *testing.T) {
	cases := []struct {
		name                string
		states              map[string]string
		dir                 DirectoryObservation
		fenceable, operator bool
	}{
		{"intact", nil, DirectoryObservation{}, false, false},
		{"d1", map[string]string{MemoryFileName: ObjectDigestMismatch}, DirectoryObservation{}, true, false},
		{"d2", map[string]string{RootFileName: ObjectDigestMismatch}, DirectoryObservation{}, true, false},
		{"d3 missing", map[string]string{StateFileName: ObjectMissing}, DirectoryObservation{}, true, false},
		{"d3 foreign", nil, DirectoryObservation{Foreign: []string{strings.Repeat("a", 64)}}, true, true},
		{"d4", map[string]string{RootFileName: ObjectSubstituted}, DirectoryObservation{}, true, true},
		{"d5", map[string]string{DataFileName: ObjectUnreadable}, DirectoryObservation{}, true, false},
		{"d6", map[string]string{ProvenanceObjectName: ObjectMissing}, DirectoryObservation{}, true, true},
		{"d7", map[string]string{ProvenanceObjectName: ObjectDigestMismatch}, DirectoryObservation{}, true, true},
		{"unclassified", map[string]string{OwnershipObjectName: ObjectDigestMismatch}, DirectoryObservation{}, false, false},
	}
	for _, c := range cases {
		d := damageFixture(t, c.states, c.dir, SourceDiskMatches, SourceDiskMatches)
		if DamageFenceable(d) != c.fenceable || DamageOperatorDisposal(d) != c.operator {
			t.Errorf("%s (%s): fenceable %v operator %v", c.name, d.Class, DamageFenceable(d), DamageOperatorDisposal(d))
		}
	}
	d := damageFixture(t, map[string]string{MemoryFileName: ObjectDigestMismatch}, DirectoryObservation{}, SourceDiskMatches, SourceDiskMatches)
	later := d
	later.ObservedAt = later.ObservedAt.Add(time.Hour)
	if !SameDamageObservations(d, later) {
		t.Fatal("the time of observation was compared")
	}
	other := d
	other.Objects[0].Observed = &ObjectIdentity{Device: 9, Inode: 99, Bytes: 4096, Mode: 0100600, Links: 1, SHA256: strings.Repeat("c", 64)}
	if SameDamageObservations(d, other) {
		t.Fatal("another observed identity of the same class compared equal")
	}
	source := d
	source.SourceRoot = SourceDiskObservation{Status: SourceDiskDiffers}
	if SameDamageObservations(d, source) {
		t.Fatal("another source pair status compared equal")
	}
	broken := d
	broken.Class = DamageD2
	if SameDamageObservations(d, broken) || DamageFenceable(broken) {
		t.Fatal("an invalid diagnosis compared or was fenceable")
	}
}
