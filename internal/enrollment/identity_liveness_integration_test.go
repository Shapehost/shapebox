//go:build integration

package enrollment

import (
	"crypto/x509"
	"errors"
	"strings"
	"testing"
)

func TestRotationFencesCompetingHostGenerations(t *testing.T) {
	s, db, ctx, _, _, identity := enrolled(t)
	old := leaf(t, identity)
	g := qualificationDigest()
	if _, err := s.Heartbeat(ctx, old, 1, qualificationCaps(g)); err != nil {
		t.Fatal(err)
	}
	first, err := s.Challenge(ctx, old, strings.Repeat("1", 32), g)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AcceptQualification(ctx, old, qualificationReceipt(first)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApproveArtifacts(ctx, "admin", "pool", strings.Repeat("4", 32), *qualificationGeneration().Artifacts); err != nil {
		t.Fatal(err)
	}
	rotated, err := s.Rotate(ctx, old, "rotate-one", csr(t))
	if err != nil {
		t.Fatal(err)
	}
	fresh := leaf(t, rotated)
	if n, err := s.Heartbeat(ctx, fresh, 2, qualificationCaps(g)); err != nil || n.State != "Ready" {
		t.Fatal("rotation lost qualification", n, err)
	}

	// Both certificates are valid during overlap. Exactly one generation
	// can win a sequence, even if the other request arrives before commit.
	type result struct {
		generation string
		err        error
	}
	start := make(chan struct{})
	done := make(chan result, 2)
	for cert, generation := range map[*x509.Certificate]string{old: strings.Repeat("a", 64), fresh: strings.Repeat("b", 64)} {
		go func() {
			<-start
			_, err := s.Heartbeat(ctx, cert, 3, qualificationCaps(generation))
			done <- result{generation, err}
		}()
	}
	close(start)
	winner, loser := <-done, <-done
	if winner.err != nil {
		winner, loser = loser, winner
	}
	if winner.err != nil || !errors.Is(loser.err, ErrStaleSequence) {
		t.Fatal("overlap results", winner, loser)
	}
	var current bool
	err = db.QueryRowContext(ctx, `SELECT last_sequence=3 AND reported_generation=$2 AND
		capabilities->>'host_generation_sha256'=$2 AND qualification_epoch=2 AND
		qualification_id IS NULL AND qualification_valid_until IS NULL FROM nodes WHERE id=$1`,
		identity.NodeID, winner.generation).Scan(&current)
	if err != nil || !current {
		t.Fatal("winning generation did not invalidate qualification exactly once", err)
	}

	// Include the heartbeat timestamp so a refused request cannot extend liveness.
	refused := func(cert *x509.Certificate, seq int64, generation string, want error) {
		t.Helper()
		snapshot := func() string {
			t.Helper()
			var row string
			if err := db.QueryRowContext(ctx, "SELECT to_jsonb(n)::text FROM nodes n WHERE id=$1", identity.NodeID).Scan(&row); err != nil {
				t.Fatal(err)
			}
			return row
		}
		before := snapshot()
		if _, err := s.Heartbeat(ctx, cert, seq, qualificationCaps(generation)); !errors.Is(err, want) || snapshot() != before {
			t.Fatalf("sequence %d expected %v and unchanged node, got %v", seq, want, err)
		}
	}
	refused(old, 2, g, ErrStaleSequence)
	refused(fresh, 3, loser.generation, ErrStaleSequence)
	if n, err := s.Heartbeat(ctx, fresh, 4, qualificationCaps(g)); err != nil || n.State != "Validating" || n.LinuxSmokeCurrent {
		t.Fatal("returning generation revived prior qualification", n, err)
	}
	if _, err := s.AcceptQualification(ctx, fresh, qualificationReceipt(first)); !errors.Is(err, ErrConflict) {
		t.Fatal("prior epoch accepted", err)
	}
	next, err := s.Challenge(ctx, fresh, strings.Repeat("2", 32), g)
	if err != nil || next.Epoch != 3 {
		t.Fatal(next, err)
	}
	if _, err := s.AcceptQualification(ctx, fresh, qualificationReceipt(next)); err != nil {
		t.Fatal(err)
	}
	if n, err := s.Heartbeat(ctx, fresh, 5, qualificationCaps(g)); err != nil || n.State != "Ready" {
		t.Fatal("new evidence did not restore readiness", n, err)
	}
	refused(old, 5, winner.generation, ErrStaleSequence)
	if err := s.AcknowledgeRotation(ctx, fresh, "rotate-one"); err != nil {
		t.Fatal(err)
	}
	refused(old, 6, winner.generation, ErrUnauthorized)
	if err := s.Revoke(ctx, "admin", identity.NodeID); err != nil {
		t.Fatal(err)
	}
	refused(fresh, 6, g, ErrUnauthorized)
}
