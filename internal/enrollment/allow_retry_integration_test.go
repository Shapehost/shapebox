//go:build integration

package enrollment

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/allowretryfixture"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// T21 and T22: the CP accepts a retried receipt like any other: valid_until
// is set, the digest covers the record, the stored jsonb keeps it, a
// re-send is idempotent and a different digest conflicts. A malformed
// record is refused as invalid before any row is touched.
func TestAcceptQualificationWithAllowRetry(t *testing.T) {
	s, db, ctx, _, _, identity := enrolled(t)
	cert := leaf(t, identity)
	generation := qualificationDigest()
	if _, e := s.Heartbeat(ctx, cert, 1, qualificationCaps(generation)); e != nil {
		t.Fatal(e)
	}
	q, e := s.Challenge(ctx, cert, strings.Repeat("1", 32), generation)
	if e != nil {
		t.Fatal(e)
	}
	malformed := qualificationReceipt(q)
	allowretryfixture.Malformed(&malformed)
	if _, e = s.AcceptQualification(ctx, cert, malformed); !errors.Is(e, ErrInvalid) {
		t.Fatal("malformed retry record accepted", e)
	}
	r := qualificationReceipt(q)
	allowretryfixture.Add(&r, "dns-allow")
	if !r.ValidQualificationEvidence() {
		t.Fatal("fixture")
	}
	accepted, e := s.AcceptQualification(ctx, cert, r)
	if e != nil || accepted.ValidUntil.IsZero() || accepted.Ready {
		t.Fatal(accepted, e)
	}
	body, _ := json.Marshal(r)
	sum := sha256.Sum256(body)
	if accepted.ReceiptSHA256 != hex.EncodeToString(sum[:]) {
		t.Fatal("digest does not cover the record")
	}
	var stored []byte
	var digest string
	if e = db.QueryRowContext(ctx, `SELECT receipt,receipt_sha256 FROM node_qualifications WHERE id=$1`, q.ID).Scan(&stored, &digest); e != nil {
		t.Fatal(e)
	}
	if digest != accepted.ReceiptSHA256 || !bytes.Contains(stored, []byte(`"allow_retry"`)) {
		t.Fatal("stored row", digest)
	}
	var reread hostruntime.Receipt
	if e = json.Unmarshal(stored, &reread); e != nil || reread.Evidence.Network.AllowRetry == nil || reread.Evidence.Network.AllowRetry.Stage != "dns-allow" {
		t.Fatal(e)
	}
	again, _ := json.Marshal(reread)
	if sum = sha256.Sum256(again); hex.EncodeToString(sum[:]) != digest {
		t.Fatal("jsonb re-read digest differs")
	}
	replay, e := s.AcceptQualification(ctx, cert, r)
	if e != nil || replay != accepted {
		t.Fatal("re-send not idempotent", e)
	}
	changed := r
	changed.Evidence.Network = cloneNetwork(r.Evidence.Network)
	changed.Evidence.Network.AllowRetry.Attempts[0].DurationMS++
	if _, e = s.AcceptQualification(ctx, cert, changed); !errors.Is(e, ErrConflict) {
		t.Fatal("different record digest accepted", e)
	}
	// The record alone distinguishes a retried pass from a clean one.
	clean := qualificationReceipt(q)
	clean.Evidence.Network.Counters = r.Evidence.Network.Counters
	if _, e = s.AcceptQualification(ctx, cert, clean); !errors.Is(e, ErrConflict) {
		t.Fatal("clean receipt replaced the retried one", e)
	}
}

func cloneNetwork(n *hostruntime.NetworkEvidence) *hostruntime.NetworkEvidence {
	raw, _ := json.Marshal(n)
	var out hostruntime.NetworkEvidence
	_ = json.Unmarshal(raw, &out)
	return &out
}
