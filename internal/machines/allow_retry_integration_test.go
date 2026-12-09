//go:build integration

package machines

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/allowretryfixture"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/qualificationtest"
)

// T34 (CP half): a provenance capture whose receipt retried one allow probe
// is valid, and the control plane authorizes it against the stored jsonb
// receipt; the stored row keeps the record and its digest.
func TestQualificationProvenanceAuthorizesRetriedReceipt(t *testing.T) {
	s, db, ctx, cert, _, _, ev, _ := transitionPreparationFixture(t)
	// The receipt names its challenge, so the node's next accepted
	// challenge gets that ID (0072 refuses rewriting an accepted row).
	qid := strings.Repeat("c", 32)
	now := time.Now().UTC().Add(-time.Second)
	receipt := provenanceTestReceipt(ev.Target.Qualification, qid, now)
	allowretryfixture.Add(&receipt, "dns-allow")
	p := hostruntime.QualificationProvenance{Version: 1, Root: ev.Target.Root, Lane: ev.Target.Qualification, RootCompatibility: ev.Target.Compatibility, LaneCompatibility: ev.Target.Compatibility, Receipt: receipt, ReceiptSHA256: transitionTestHash(receipt), StartedAt: now, CompletedAt: now.Add(time.Millisecond * 3)}
	if !p.Valid() {
		t.Fatal("retried capture invalid")
	}
	raw, _ := json.Marshal(receipt)
	requalify(t, ctx, db, "node-a", qualificationtest.Requalification{ID: qid, Receipt: `$2::jsonb`, ReceiptSHA256: `$3`, Args: []any{string(raw), p.ReceiptSHA256}})
	authorization, e := s.AuthorizeQualificationProvenance(ctx, cert, p)
	if e != nil || !authorization.Acceptance.ValidFor(p) {
		t.Fatal("authorize retried receipt", e)
	}
	var stored []byte
	if e = db.QueryRowContext(ctx, `SELECT receipt FROM node_qualifications WHERE id=$1`, qid).Scan(&stored); e != nil {
		t.Fatal(e)
	}
	if !bytes.Contains(stored, []byte(`"allow_retry"`)) {
		t.Fatal("stored receipt lost the record")
	}
	var reread hostruntime.Receipt
	if e = json.Unmarshal(stored, &reread); e != nil || transitionTestHash(reread) != p.ReceiptSHA256 {
		t.Fatal("jsonb re-read digest", e)
	}
	// A capture whose record was altered no longer matches the accepted row.
	changed := p
	changed.Receipt.Evidence.Network = cloneNetwork(receipt.Evidence.Network)
	changed.Receipt.Evidence.Network.AllowRetry.Attempts[0].DurationMS++
	changed.ReceiptSHA256 = transitionTestHash(changed.Receipt)
	if !changed.Valid() {
		t.Fatal("changed capture fixture")
	}
	if _, e = s.AuthorizeQualificationProvenance(ctx, cert, changed); e == nil {
		t.Fatal("altered retry record attested")
	}
}

func cloneNetwork(n *hostruntime.NetworkEvidence) *hostruntime.NetworkEvidence {
	raw, _ := json.Marshal(n)
	var out hostruntime.NetworkEvidence
	_ = json.Unmarshal(raw, &out)
	return &out
}
