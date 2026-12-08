package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func provenanceAcceptanceFixture(t *testing.T) (*PersistentFleet, QualificationProvenance, QualificationProvenanceAcceptance, *executiongrant.Signer) {
	t.Helper()
	root, lane, observe, execute := qualificationProvenanceFixture(t)
	r, e := captureQualification(context.Background(), root, lane, testID, observe, execute)
	if e != nil {
		t.Fatal(e)
	}
	journal := filepath.Join(lane.Workspace, "operations")
	if e = os.Mkdir(journal, 0700); e != nil {
		t.Fatal(e)
	}
	if e = writeExclusive(journal, testID+".intent.json", intent{GenerationSHA256: r.GenerationSHA256, OperationID: testID, ProfileSHA256: r.ProfileSHA256, StartedAt: r.StartedAt}); e != nil {
		t.Fatal(e)
	}
	if e = writeExclusive(journal, testID+".receipt.json", r); e != nil {
		t.Fatal(e)
	}
	fleet := &PersistentFleet{p: root, qualification: &qualificationLane{profile: lane}}
	p, e := fleet.LookupQualificationProvenance(context.Background(), testID)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	c := QualificationProvenanceAcceptance{Version: 1, NodeID: "node", ChallengeID: testID, Epoch: 1, GenerationSHA256: p.Lane.hash(), ReceiptSHA256: p.ReceiptSHA256, ProvenanceSHA256: p.SHA256(), AcceptedAt: now, ValidUntil: now.Add(15 * time.Minute)}
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	return fleet, p, c, signer
}
func TestQualificationProvenanceSignedAcceptanceImmutableAndHistorical(t *testing.T) {
	f, p, c, s := provenanceAcceptanceFixture(t)
	now := time.Now().UTC()
	g, e := s.SignCheckpoint(executiongrant.QualificationProvenanceAcceptScope, c.SHA256(), c.NodeID, c.GenerationSHA256, c.ChallengeID, now, now.Add(30*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	r, e := f.AcceptQualificationProvenance(context.Background(), c, g, s.PublicKey())
	if e != nil || !r.ValidFor(p, s.PublicKey()) {
		t.Fatal("accept", e)
	}
	later := now.Add(time.Microsecond)
	g2, e := s.SignCheckpoint(executiongrant.QualificationProvenanceAcceptScope, c.SHA256(), c.NodeID, c.GenerationSHA256, c.ChallengeID, later, later.Add(30*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	replay, e := f.AcceptQualificationProvenance(context.Background(), c, g2, s.PublicKey())
	if e != nil || snapshotHash(r) != snapshotHash(replay) {
		t.Fatal("immutable binding replay", e)
	}
	capture, accepted, e := f.LookupAcceptedQualificationProvenance(context.Background(), testID, s.PublicKey())
	if e != nil || capture.SHA256() != p.SHA256() || snapshotHash(accepted) != snapshotHash(r) {
		t.Fatal("historical binding", e)
	}
	c.Epoch++
	g, e = s.SignCheckpoint(executiongrant.QualificationProvenanceAcceptScope, c.SHA256(), c.NodeID, c.GenerationSHA256, c.ChallengeID, now, now.Add(30*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.AcceptQualificationProvenance(context.Background(), c, g, s.PublicKey()); e == nil {
		t.Fatal("rebound historical capture")
	}
}
func TestQualificationProvenanceAcceptanceRequiresExactSignedReceipt(t *testing.T) {
	for _, kind := range []string{"scope", "receipt", "capture", "generation", "expired", "unsigned", "canceled"} {
		t.Run(kind, func(t *testing.T) {
			f, _, c, s := provenanceAcceptanceFixture(t)
			now := time.Now().UTC()
			until := now.Add(30 * time.Second)
			scope := executiongrant.QualificationProvenanceAcceptScope
			switch kind {
			case "scope":
				scope = executiongrant.CheckpointResumeScope
			case "receipt":
				c.ReceiptSHA256 = strings.Repeat("f", 64)
			case "capture":
				c.ProvenanceSHA256 = strings.Repeat("f", 64)
			case "generation":
				c.GenerationSHA256 = strings.Repeat("f", 64)
			case "expired":
				now = c.AcceptedAt
				until = now.Add(time.Nanosecond)
			}
			g, e := s.SignCheckpoint(scope, c.SHA256(), c.NodeID, c.GenerationSHA256, c.ChallengeID, now, until)
			if e != nil {
				t.Fatal(e)
			}
			if kind == "unsigned" {
				g.Signature = ""
			}
			ctx := context.Background()
			if kind == "canceled" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if _, e = f.AcceptQualificationProvenance(ctx, c, g, s.PublicKey()); e == nil {
				t.Fatal("untrusted acceptance persisted")
			}
			if _, e = os.Stat(filepath.Join(f.p.Workspace, "qualification-provenance", testID+".accepted.json")); !os.IsNotExist(e) {
				t.Fatal("refusal mutated binding", e)
			}
		})
	}
}
