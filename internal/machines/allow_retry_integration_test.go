//go:build integration

package machines

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/allowretryfixture"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// T34 (CP half): a provenance capture whose receipt retried one allow probe
// is valid, and the control plane authorizes it against the stored jsonb
// receipt; the stored row keeps the record and its digest.
func TestQualificationProvenanceAuthorizesRetriedReceipt(t *testing.T) {
	s, db, ctx, cert, _, _, ev, _ := transitionPreparationFixture(t)
	qid := strings.Repeat("b", 32)
	now := time.Now().UTC().Add(-time.Second)
	receipt := provenanceTestReceipt(ev.Target.Qualification, qid, now)
	allowretryfixture.Add(&receipt, "dns-allow")
	p := hostruntime.QualificationProvenance{Version: 1, Root: ev.Target.Root, Lane: ev.Target.Qualification, RootCompatibility: ev.Target.Compatibility, LaneCompatibility: ev.Target.Compatibility, Receipt: receipt, ReceiptSHA256: transitionTestHash(receipt), StartedAt: now, CompletedAt: now.Add(time.Millisecond * 3)}
	if !p.Valid() {
		t.Fatal("retried capture invalid")
	}
	raw, _ := json.Marshal(receipt)
	if _, e := db.ExecContext(ctx, `UPDATE node_qualifications SET receipt=$2,receipt_sha256=$3,accepted_at=clock_timestamp(),valid_until=clock_timestamp()+interval '15 minutes' WHERE id=$1`, qid, string(raw), p.ReceiptSHA256); e != nil {
		t.Fatal(e)
	}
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
