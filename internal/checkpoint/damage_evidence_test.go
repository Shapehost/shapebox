package checkpoint

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDamageEvidenceCorpus(t *testing.T) {
	for _, k := range damageKinds() {
		t.Run(k.name, func(t *testing.T) {
			if k.root && os.Geteuid() != 0 {
				t.Skip("requires root")
			}
			s, root, m := publishedDamageFixture(t)
			k.inject(t, root, m)
			d := diagnose(t, s, m)
			fenced := d
			fenced.ObservedAt = d.ObservedAt.Add(time.Second)
			before := storeTree(t, root)
			fence := strings.Repeat("a", 64)
			e, err := s.InspectDamageEvidence(ReadOnlyContext(t.Context()), m, sourceProof(m), fence, fenced, []DamageDiagnosis{d}, DefaultDamagePolicy())
			if !equalTrees(before, storeTree(t, root)) {
				t.Fatal("inspection modified store")
			}
			if k.class != DamageD1 && k.class != DamageD2 {
				if err == nil || e != (DamageEvidence{}) {
					t.Fatal("issued evidence for held or intact checkpoint")
				}
				return
			}
			if err != nil || e.CheckpointID != m.CheckpointID || e.ManifestSHA256 != m.SHA256() || e.FenceSHA256 != fence || e.DiagnosisSHA256 != fenced.SHA256() || !storeHash.MatchString(e.ProvenanceSHA256) {
				t.Fatal("evidence binding", err)
			}
			for i, obj := range e.Objects {
				want := d.Objects[i]
				if obj.Name != want.Name || obj.State != want.State || obj.Expected != want.Expected || obj.Observed != *want.Observed || obj.Errno != want.Errno {
					t.Fatal("wrong publication member", i)
				}
			}
		})
	}
}

func TestDamageEvidenceRefusesDrift(t *testing.T) {
	for _, kind := range []string{"changed", "provenance", "journal", "history", "intent", "export", "foreign", "cancel", "exit", "history_bound", "invalid_policy", "fence"} {
		t.Run(kind, func(t *testing.T) {
			s, root, m := publishedDamageFixture(t)
			damageOriginal(t, root, m, MemoryFileName)
			d := diagnose(t, s, m)
			history := []DamageDiagnosis{d}
			ctx := t.Context()
			exit := sourceProof(m)
			policy := DefaultDamagePolicy()
			fence := strings.Repeat("b", 64)
			switch kind {
			case "changed":
				damageOriginal(t, root, m, StateFileName)
			case "provenance":
				replaceInode(ProvenanceObjectName)(t, root, m)
			case "journal":
				replaceInode(OwnershipObjectName)(t, root, m)
			case "history":
				old := d
				old.Objects[6].State = ObjectMissing
				old.Objects[6].Observed = nil
				old.OwnershipRevision = 0
				old.OwnershipPhase = ""
				old.Class = DeriveDamageClass(old.Objects, old.Directory)
				old.ObservedAt = d.ObservedAt.Add(-time.Hour)
				if !DamageJournalHold(old) {
					t.Fatal("journal fixture")
				}
				history = []DamageDiagnosis{old, d}
			case "intent", "export":
				name := m.CheckpointID + ".collection-intent.json"
				if kind == "export" {
					name = exportName(m.CheckpointID)
				}
				if err := os.WriteFile(filepath.Join(root, name), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			case "foreign":
				if err := os.WriteFile(filepath.Join(root, m.CheckpointID, "unexpected"), []byte("x"), 0600); err != nil {
					t.Fatal(err)
				}
			case "cancel":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "exit":
				exit = ExitProof{}
			case "history_bound":
				history = make([]DamageDiagnosis, 65)
				for i := range history {
					history[i] = d
					history[i].ObservedAt = d.ObservedAt.Add(time.Duration(i-64) * time.Hour)
				}
			case "invalid_policy":
				policy.D5Diagnoses = 1
			case "fence":
				fence = ""
			}
			before := storeTree(t, root)
			if e, err := s.InspectDamageEvidence(ctx, m, exit, fence, d, history, policy); err == nil || e != (DamageEvidence{}) {
				t.Fatal("accepted drift")
			}
			if !equalTrees(before, storeTree(t, root)) {
				t.Fatal("inspection modified store")
			}
		})
	}
}

func TestDamageEvidencePersistence(t *testing.T) {
	s, _, m := publishedDamageFixture(t)
	d := diagnose(t, s, m)
	id := *d.Objects[0].Observed
	id.SHA256 = ""
	d.Objects[0].Observed = &id
	d.Objects[0].State, d.Objects[0].Errno = ObjectUnreadable, 5
	d.Class = DeriveDamageClass(d.Objects, d.Directory)
	p := DefaultDamagePolicy()
	run := func(d DamageDiagnosis) []DamageDiagnosis {
		h := []DamageDiagnosis{d, d, d}
		for i := range h {
			h[i].ObservedAt = d.ObservedAt.Add(time.Duration(i-2) * p.D5Spacing())
		}
		return h
	}
	h := run(d)
	if !damageEvidenceHistory(d, h, p) || damageEvidenceHistory(d, h[1:], p) {
		t.Fatal("persistence count")
	}
	h[1].ObservedAt = h[0].ObservedAt.Add(time.Second)
	if damageEvidenceHistory(d, h, p) {
		t.Fatal("short spacing")
	}
	h = run(d)
	h[1].Objects[0].Errno++
	if damageEvidenceHistory(d, h, p) {
		t.Fatal("changed errno")
	}
	replaced := d
	wrong := id
	wrong.Inode++
	replaced.Objects[0].Observed = &wrong
	if damageEvidenceHistory(replaced, run(replaced), p) {
		t.Fatal("unreadable inode replaced")
	}
	for _, prior := range []*ObjectIdentity{nil, &wrong} {
		h = run(d)
		h[0].Objects[0].Observed = prior
		if !h[0].Valid() || damageEvidenceHistory(d, h, p) {
			t.Error("counted an earlier unknown or changed unreadable inode")
		}
	}
	mixed := d
	mixed.Objects[1].State = ObjectMissing
	mixed.Objects[1].Observed = nil
	mixed.Class = DeriveDamageClass(mixed.Objects, mixed.Directory)
	if mixed.Class != DamageD3 || damageEvidenceHistory(mixed, run(mixed), p) {
		t.Fatal("mixed absence and read failure")
	}
	if _, err := s.InspectDamageEvidence(t.Context(), m, sourceProof(m), strings.Repeat("f", 64), d, run(d), p); err == nil {
		t.Fatal("healed fault still admitted")
	}
}
