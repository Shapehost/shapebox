package checkpoint

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// damagedCollectionFixture runs the real D1 store path: publish, source exit,
// same-inode damage, inspection, RetireDamaged and CollectDamaged. It returns
// the captured intent, receipt and provenance bytes exactly as the reboot
// inventory would hold them.
func damagedCollectionFixture(t *testing.T, name string) (CollectionReceipt, DiskRecoveryEvidence, [3][]byte) {
	t.Helper()
	s, root, m, ev := integrityFixture(t, name)
	defer s.Close()
	ctx := context.Background()
	if _, e := s.RetireDamaged(ctx, m.CheckpointID, m.SHA256(), ev); e != nil {
		t.Fatal(e)
	}
	r, e := s.CollectDamaged(ctx, m.CheckpointID, m.SHA256(), ev)
	if e != nil || r.Integrity == nil || *r.Integrity != ev {
		t.Fatal("damaged collection", e)
	}
	var raw [3][]byte
	for i, suffix := range []string{".collection-intent.json", ".collected.json", ".provenance.json"} {
		raw[i], e = os.ReadFile(filepath.Join(root, m.CheckpointID+suffix))
		if e != nil {
			t.Fatal(e)
		}
	}
	return r, ev, raw
}

func rewriteSnapshotJSON(t *testing.T, raw []byte, out any, change func()) []byte {
	t.Helper()
	if e := json.Unmarshal(raw, out); e != nil {
		t.Fatal(e)
	}
	change()
	b, e := json.Marshal(out)
	if e != nil {
		t.Fatal(e)
	}
	return append(b, '\n')
}

func flipDigest(d string) string {
	if d[0] == '0' {
		return "1" + d[1:]
	}
	return "0" + d[1:]
}

func TestDamagedCollectionSnapshotAcceptsOnlyExactD1Receipt(t *testing.T) {
	for _, name := range []string{MemoryFileName, StateFileName} {
		t.Run(name, func(t *testing.T) {
			r, ev, raw := damagedCollectionFixture(t, name)
			gid := uint32(os.Getegid())
			if e := ValidateDamagedCollectionSnapshot(raw[0], raw[1], raw[2], r, ev, r.Ownership, gid); e != nil {
				t.Fatal("exact D1 receipt refused", e)
			}
			// The strict reader's callers never produce integrity history.
			if e := ValidateCollectionSnapshot(raw[0], raw[1], raw[2], r, r.Ownership, gid); e == nil {
				t.Fatal("strict snapshot reader accepted an integrity-marked receipt")
			}
			cases := map[string]func(i, c, p *[]byte, expected *CollectionReceipt, evidence *DiskRecoveryEvidence, owner *Ownership){
				"caller_evidence_differs": func(_, _, _ *[]byte, _ *CollectionReceipt, evidence *DiskRecoveryEvidence, _ *Ownership) {
					evidence.Memory.ObservedSHA256 = flipDigest(evidence.Memory.ObservedSHA256)
				},
				"receipt_without_integrity": func(_, c, _ *[]byte, expected *CollectionReceipt, _ *DiskRecoveryEvidence, _ *Ownership) {
					expected.Integrity = nil
				},
				"evidence_bad_provenance_hash": func(i, c, _ *[]byte, expected *CollectionReceipt, evidence *DiskRecoveryEvidence, _ *Ownership) {
					evidence.ProvenanceSHA256 = flipDigest(evidence.ProvenanceSHA256)
					x := *evidence
					expected.Integrity = &x
					var in collectionIntent
					*i = rewriteSnapshotJSON(t, *i, &in, func() { in.Integrity = &x })
					var out CollectionReceipt
					*c = rewriteSnapshotJSON(t, *c, &out, func() { out.Integrity = &x })
				},
				"evidence_foreign_inode": func(i, c, _ *[]byte, expected *CollectionReceipt, evidence *DiskRecoveryEvidence, _ *Ownership) {
					evidence.State.Inode++
					x := *evidence
					expected.Integrity = &x
					var in collectionIntent
					*i = rewriteSnapshotJSON(t, *i, &in, func() { in.Integrity = &x })
					var out CollectionReceipt
					*c = rewriteSnapshotJSON(t, *c, &out, func() { out.Integrity = &x })
				},
				"evidence_claims_intact": func(i, c, _ *[]byte, expected *CollectionReceipt, evidence *DiskRecoveryEvidence, _ *Ownership) {
					evidence.Memory.ObservedSHA256 = evidence.Memory.ExpectedSHA256
					evidence.State.ObservedSHA256 = evidence.State.ExpectedSHA256
					x := *evidence
					expected.Integrity = &x
					var in collectionIntent
					*i = rewriteSnapshotJSON(t, *i, &in, func() { in.Integrity = &x })
					var out CollectionReceipt
					*c = rewriteSnapshotJSON(t, *c, &out, func() { out.Integrity = &x })
				},
				"ownership_names_resume": func(_, _, _ *[]byte, expected *CollectionReceipt, _ *DiskRecoveryEvidence, owner *Ownership) {
					owner.Resume = &ResumeIdentity{OperationID: strings.Repeat("6", 32), AssignmentID: strings.Repeat("7", 32), AssignmentEpoch: 1, MachineGeneration: 2, NodeGenerationSHA256: strings.Repeat("8", 64)}
					expected.Ownership = *owner
				},
				"ownership_revision": func(_, _, _ *[]byte, expected *CollectionReceipt, _ *DiskRecoveryEvidence, owner *Ownership) {
					owner.Revision = 3
					expected.Ownership = *owner
				},
				"ownership_differs_from_receipt": func(_, _, _ *[]byte, _ *CollectionReceipt, _ *DiskRecoveryEvidence, owner *Ownership) {
					owner.Revision = 3
				},
				"intent_without_integrity": func(i, _, _ *[]byte, _ *CollectionReceipt, _ *DiskRecoveryEvidence, _ *Ownership) {
					var in collectionIntent
					*i = rewriteSnapshotJSON(t, *i, &in, func() { in.Integrity = nil })
				},
				"intent_foreign_object": func(i, _, _ *[]byte, _ *CollectionReceipt, _ *DiskRecoveryEvidence, _ *Ownership) {
					var in collectionIntent
					*i = rewriteSnapshotJSON(t, *i, &in, func() { in.Files[0].Inode++ })
				},
				"intent_foreign_directory": func(i, _, _ *[]byte, _ *CollectionReceipt, _ *DiskRecoveryEvidence, _ *Ownership) {
					var in collectionIntent
					*i = rewriteSnapshotJSON(t, *i, &in, func() { in.Directory.Inode++ })
				},
				"receipt_changed": func(_, c, _ *[]byte, _ *CollectionReceipt, _ *DiskRecoveryEvidence, _ *Ownership) {
					var out CollectionReceipt
					*c = rewriteSnapshotJSON(t, *c, &out, func() { out.CollectedAt = out.CollectedAt.Add(time.Nanosecond) })
				},
				"receipt_noncanonical": func(_, c, _ *[]byte, _ *CollectionReceipt, _ *DiskRecoveryEvidence, _ *Ownership) {
					*c = append(*c, '\n')
				},
				"provenance_missing": func(_, _, p *[]byte, _ *CollectionReceipt, _ *DiskRecoveryEvidence, _ *Ownership) {
					*p = nil
				},
				"provenance_changed": func(_, _, p *[]byte, _ *CollectionReceipt, _ *DiskRecoveryEvidence, _ *Ownership) {
					var pp publicationProvenance
					*p = rewriteSnapshotJSON(t, *p, &pp, func() { pp.Files[2].Inode++ })
				},
				"version_two": func(_, _, _ *[]byte, expected *CollectionReceipt, _ *DiskRecoveryEvidence, _ *Ownership) {
					expected.Version = 2
				},
			}
			for bad, change := range cases {
				t.Run(bad, func(t *testing.T) {
					i, c, p := append([]byte(nil), raw[0]...), append([]byte(nil), raw[1]...), append([]byte(nil), raw[2]...)
					expected, evidence, owner := r, ev, r.Ownership
					x := *r.Integrity
					expected.Integrity = &x
					change(&i, &c, &p, &expected, &evidence, &owner)
					if e := ValidateDamagedCollectionSnapshot(i, c, p, expected, evidence, owner, gid); e == nil {
						t.Fatal("accepted")
					}
				})
			}
		})
	}
}

func TestDiskRecoverySnapshotBindsProvenance(t *testing.T) {
	s, root, m, ev := integrityFixture(t, MemoryFileName)
	defer s.Close()
	raw, e := os.ReadFile(filepath.Join(root, m.CheckpointID+".provenance.json"))
	if e != nil {
		t.Fatal(e)
	}
	if e = ValidateDiskRecoverySnapshot(raw, m, ev); e != nil {
		t.Fatal("exact evidence refused", e)
	}
	for bad, change := range map[string]func(*[]byte, *Manifest, *DiskRecoveryEvidence){
		"provenance_hash":   func(_ *[]byte, _ *Manifest, e *DiskRecoveryEvidence) { e.ProvenanceSHA256 = flipDigest(e.ProvenanceSHA256) },
		"memory_inode":      func(_ *[]byte, _ *Manifest, e *DiskRecoveryEvidence) { e.Memory.Inode++ },
		"memory_device":     func(_ *[]byte, _ *Manifest, e *DiskRecoveryEvidence) { e.Memory.Device++ },
		"state_inode":       func(_ *[]byte, _ *Manifest, e *DiskRecoveryEvidence) { e.State.Inode++ },
		"state_bytes":       func(_ *[]byte, _ *Manifest, e *DiskRecoveryEvidence) { e.State.Bytes++ },
		"no_damage":         func(_ *[]byte, _ *Manifest, e *DiskRecoveryEvidence) { e.Memory.ObservedSHA256 = e.Memory.ExpectedSHA256 },
		"foreign_manifest":  func(_ *[]byte, m *Manifest, _ *DiskRecoveryEvidence) { m.CreatedAt = m.CreatedAt.Add(time.Second) },
		"noncanonical":      func(p *[]byte, _ *Manifest, _ *DiskRecoveryEvidence) { *p = append(*p, '\n') },
		"missing":           func(p *[]byte, _ *Manifest, _ *DiskRecoveryEvidence) { *p = nil },
		"changed_directory": func(p *[]byte, _ *Manifest, _ *DiskRecoveryEvidence) {
			var pp publicationProvenance
			*p = rewriteSnapshotJSON(t, *p, &pp, func() { pp.Directory.Inode++ })
		},
	} {
		t.Run(bad, func(t *testing.T) {
			p, mm, e := append([]byte(nil), raw...), m, ev
			change(&p, &mm, &e)
			if ValidateDiskRecoverySnapshot(p, mm, e) == nil {
				t.Fatal("accepted")
			}
		})
	}
}
