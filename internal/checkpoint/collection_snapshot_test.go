package checkpoint

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCollectionSnapshotPureExactHistory(t *testing.T) {
	s, root, m := collectFixture(t)
	defer s.Close()
	r, e := s.Collect(context.Background(), m.CheckpointID, m.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	read := func(suffix string) []byte {
		t.Helper()
		raw, e := os.ReadFile(filepath.Join(root, m.CheckpointID+suffix))
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	intent, receipt, provenance := read(".collection-intent.json"), read(".collected.json"), read(".provenance.json")
	if e := ValidateCollectionSnapshot(intent, receipt, provenance, r, r.Ownership, uint32(os.Getegid())); e != nil {
		t.Fatal(e)
	}
	for _, bad := range []string{"missing_intent", "changed_intent_inode", "changed_manifest", "changed_ownership", "changed_receipt", "noncanonical", "unknown_field", "changed_provenance"} {
		t.Run(bad, func(t *testing.T) {
			i, c, p := append([]byte(nil), intent...), append([]byte(nil), receipt...), append([]byte(nil), provenance...)
			expected := r
			owner := r.Ownership
			switch bad {
			case "missing_intent":
				i = nil
			case "changed_intent_inode":
				var in collectionIntent
				json.Unmarshal(i, &in)
				in.Directory.Inode++
				i, _ = json.Marshal(in)
				i = append(i, '\n')
			case "changed_manifest":
				expected.Manifest.CheckpointID = "11111111111111111111111111111111"
			case "changed_ownership":
				owner.Revision++
			case "changed_receipt":
				var result CollectionReceipt
				json.Unmarshal(c, &result)
				result.CollectedAt = result.CollectedAt.Add(1)
				c, _ = json.Marshal(result)
				c = append(c, '\n')
			case "noncanonical":
				i = append(i, '\n')
			case "unknown_field":
				i = append(i[:len(i)-2], []byte(",\"foreign\":1}\n")...)
			case "changed_provenance":
				p = nil
			}
			if e := ValidateCollectionSnapshot(i, c, p, expected, owner, uint32(os.Getegid())); e == nil {
				t.Fatal("foreign collection history accepted")
			}
		})
	}
}

func TestCollectionSnapshotHistoricalServiceGroup(t *testing.T) {
	if os.Getegid() == 61002 {
		t.Skip("requires inspector distinct from historical service group")
	}
	s, root, m := collectFixture(t)
	defer s.Close()
	r, e := s.Collect(context.Background(), m.CheckpointID, m.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	read := func(suffix string) []byte {
		t.Helper()
		raw, e := os.ReadFile(filepath.Join(root, m.CheckpointID+suffix))
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	var in collectionIntent
	var publication publicationProvenance
	if json.Unmarshal(read(".collection-intent.json"), &in) != nil || json.Unmarshal(read(".provenance.json"), &publication) != nil {
		t.Fatal("history decode")
	}
	in.Directory.GID = 61002
	publication.Directory.GID = 61002
	for i := range in.Files {
		in.Files[i].GID = 61002
		publication.Files[i].GID = 61002
	}
	canonical := func(v any) []byte {
		raw, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return append(raw, '\n')
	}
	if in.valid() {
		t.Fatal("live collector adopted foreign process group")
	}
	receipt := read(".collected.json")
	if e := ValidateCollectionSnapshot(canonical(in), receipt, canonical(publication), r, r.Ownership, 61002); e != nil {
		t.Fatal("exact captured group refused", e)
	}
	if e := ValidateCollectionSnapshot(canonical(in), receipt, canonical(publication), r, r.Ownership, uint32(os.Getegid())); e == nil {
		t.Fatal("caller group substituted for captured identity")
	}
	in.Files[0].GID = uint32(os.Getegid())
	if e := ValidateCollectionSnapshot(canonical(in), receipt, canonical(publication), r, r.Ownership, 61002); e == nil {
		t.Fatal("mixed historical group accepted")
	}
}

// TestCollectionSnapshotVersionTwoBindsIntentReferences pins that a completed
// version 2 snapshot is accepted only when the durable intent carried exactly
// the receipt's version and resume disposal references, as the live store
// requires before it completes a collection.
func TestCollectionSnapshotVersionTwoBindsIntentReferences(t *testing.T) {
	s, root, m, refs := disposedOwnershipFixture(t)
	defer s.Close()
	ctx := context.Background()
	if _, e := s.RetireAfterResumeDisposals(ctx, m.CheckpointID, m.SHA256(), refs); e != nil {
		t.Fatal(e)
	}
	r, e := s.CollectAfterResumeDisposals(ctx, m.CheckpointID, m.SHA256(), refs)
	if e != nil || r.Version != 2 {
		t.Fatal("version two collection", e)
	}
	read := func(suffix string) []byte {
		t.Helper()
		raw, e := os.ReadFile(filepath.Join(root, m.CheckpointID+suffix))
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	intent, receipt, provenance := read(".collection-intent.json"), read(".collected.json"), read(".provenance.json")
	if e := ValidateCollectionSnapshot(intent, receipt, provenance, r, r.Ownership, uint32(os.Getegid())); e != nil {
		t.Fatal("exact version two history refused", e)
	}
	for name, change := range map[string]func(*collectionIntent){
		"intent_receipt_digest_substituted": func(in *collectionIntent) { in.ResumeDisposals[0].ReceiptSHA256 = strings.Repeat("9", 64) },
		"intent_disposal_operation_changed": func(in *collectionIntent) { in.ResumeDisposals[0].OperationID = strings.Repeat("8", 32) },
		"intent_disposal_time_changed":      func(in *collectionIntent) { in.ResumeDisposals[0].DisposedAt = in.ResumeDisposals[0].DisposedAt.Add(1) },
	} {
		t.Run(name, func(t *testing.T) {
			var in collectionIntent
			if e := json.Unmarshal(intent, &in); e != nil {
				t.Fatal(e)
			}
			change(&in)
			if !in.validWithOwner(uint32(os.Geteuid()), uint32(os.Getegid())) {
				t.Fatal("tampered intent must stay self-valid to reach the binding")
			}
			i, _ := json.Marshal(in)
			if e := ValidateCollectionSnapshot(append(i, '\n'), receipt, provenance, r, r.Ownership, uint32(os.Getegid())); e == nil {
				t.Fatal("intent with a different disposal chain accepted")
			}
		})
	}
}
