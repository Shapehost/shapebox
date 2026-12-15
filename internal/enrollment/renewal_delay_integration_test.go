//go:build integration

package enrollment

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// Exercise the inventory side of a slow renewal. Unlike an already accepted
// receipt, the pending result must still be committed after liveness returns.
func TestPendingRenewalAfterHeartbeatGap(t *testing.T) {
	for _, path := range []string{"same-generation", "omitted-then-restored"} {
		t.Run(path, func(t *testing.T) {
			s, db, ctx, _, _, identity := enrolled(t)
			cert := leaf(t, identity)
			g := qualificationDigest()
			heartbeat := func(seq int64, caps []byte) {
				t.Helper()
				if _, err := s.Heartbeat(ctx, cert, seq, caps); err != nil {
					t.Fatal(err)
				}
			}
			challenge := func(key string) QualificationChallenge {
				t.Helper()
				q, err := s.Challenge(ctx, cert, strings.Repeat(key, 32), g)
				if err != nil {
					t.Fatal(err)
				}
				return q
			}
			check := func(state string, approved bool) {
				t.Helper()
				nodes, err := s.List(ctx, "admin")
				if err != nil || len(nodes) != 1 {
					t.Fatal(nodes, err)
				}
				n := nodes[0]
				if n.State != state || n.ArtifactPolicyApproved != approved || n.LinuxSmokeCurrent != (state == "Ready") {
					t.Fatalf("want %s, approved=%t, got %+v", state, approved, n)
				}
			}
			heartbeat(1, qualificationCaps(g))
			if _, err := s.ApproveArtifacts(ctx, "admin", "pool", strings.Repeat("a", 32), *qualificationGeneration().Artifacts); err != nil {
				t.Fatal(err)
			}
			first := challenge("1")
			if _, err := s.AcceptQualification(ctx, cert, qualificationReceipt(first)); err != nil {
				t.Fatal(err)
			}
			check("Ready", true)
			heartbeat(2, qualificationCaps(g))
			q := challenge("2")

			// Model the 133s renewal gap without sleeping. The prior smoke
			// expires during the gap. This challenge is still within its
			// five-minute window, with 29s of preparation and an 83s smoke.
			const gap = 133 * time.Second
			if ageQualifications(t, ctx, db, gap, "id=$2", q.ID) != 1 {
				t.Fatal("missing pending challenge")
			}
			// Give the first qualification 75s left at renewal start,
			// matching the synthetic lifetime in the agent timing test.
			if ageQualifications(t, ctx, db, 15*time.Minute-75*time.Second+gap, "id=$2", first.ID) != 1 {
				t.Fatal("missing initial qualification")
			}
			if _, err := db.ExecContext(ctx, `UPDATE nodes n SET last_heartbeat_at=pending.issued_at,
 qualification_valid_until=prior.valid_until FROM node_qualifications prior, node_qualifications pending
 WHERE n.id=$1 AND prior.id=n.qualification_id AND pending.id=$2`, identity.NodeID, q.ID); err != nil {
				t.Fatal(err)
			}
			r := qualificationReceipt(q)
			r.StartedAt = q.IssuedAt.Add(-gap + 29*time.Second)
			r.CompletedAt = r.StartedAt.Add(83 * time.Second)
			check("Validating", true)
			if _, err := s.AcceptQualification(ctx, cert, r); !errors.Is(err, ErrUnavailable) {
				t.Fatal("stale heartbeat admitted pending result", err)
			}
			if path == "omitted-then-restored" {
				heartbeat(3, []byte(`{}`))
				heartbeat(4, qualificationCaps(g))
				check("Validating", false)
				if _, err := s.AcceptQualification(ctx, cert, r); !errors.Is(err, ErrConflict) {
					t.Fatal("old renewal crossed generation epoch", err)
				}
				fresh := challenge("3")
				if fresh.Epoch <= q.Epoch {
					t.Fatal("missing generation did not advance epoch")
				}
				r = qualificationReceipt(fresh)
			} else {
				heartbeat(3, qualificationCaps(g))
				check("Validating", true)
			}
			accepted, err := s.AcceptQualification(ctx, cert, r)
			if err != nil || accepted.ChallengeID != r.OperationID {
				t.Fatal("recovery acceptance", accepted, err)
			}
			if replay, err := s.AcceptQualification(ctx, cert, r); err != nil || replay != accepted {
				t.Fatal("replay changed renewal", replay, err)
			}
			check("Ready", true)
			if events := enrollmentAudit(t, ctx, db, "qualification.accept", identity.NodeID); len(events) != 2 || events[1].Details["challenge_id"] != r.OperationID {
				t.Fatal("expected only initial and recovered qualification acceptances", events)
			}
		})
	}
}
