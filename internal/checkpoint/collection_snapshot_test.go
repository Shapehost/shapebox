package checkpoint

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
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
	if e := ValidateCollectionSnapshot(intent, receipt, provenance, r, r.Ownership); e != nil {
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
			if e := ValidateCollectionSnapshot(i, c, p, expected, owner); e == nil {
				t.Fatal("foreign collection history accepted")
			}
		})
	}
}
