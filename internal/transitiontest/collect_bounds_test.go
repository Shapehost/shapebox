package transitiontest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"testing"
	"time"
)

func TestCollectFullReceiptBounds(t *testing.T) {
	for _, q := range []hostruntime.TransitionCollectCommand{func() hostruntime.TransitionCollectCommand { c, _ := Collect(); return c }(), LargeCollect()} {
		raw, _ := json.Marshal(q)
		if !q.Valid() || len(raw) > hostruntime.CheckpointPrelaunchMaxBytes {
			t.Fatal("command limit changed")
		}
		r := CollectResult(q, q.IssuedAt.Add(time.Second))
		raw, _ = json.Marshal(r)
		sum := sha256.Sum256(append([]byte("agents-cloud/checkpoint-transition-collect-result/v1\x00"), raw...))
		if !r.ValidFor(q) || r.SHA256() != hex.EncodeToString(sum[:]) {
			t.Fatal("valid receipt hash missing or domain changed")
		}
		if len(raw) > hostruntime.TransitionCollectResultMaxBytes {
			t.Fatal("receipt exceeds bound")
		}
	}
	q := LargeCollect()
	r := CollectResult(q, q.IssuedAt.Add(time.Second))
	raw, _ := json.Marshal(r)
	if len(raw) <= hostruntime.CheckpointPrelaunchMaxBytes {
		t.Fatal("fixture does not cross old receipt bound")
	}
	// Invalid nested ownership must never acquire an apparently valid receipt hash.
	r.Collection.Ownership.Revision++
	if r.ValidFor(q) || r.SHA256() != "" {
		t.Fatal("changed lineage accepted")
	}
}
