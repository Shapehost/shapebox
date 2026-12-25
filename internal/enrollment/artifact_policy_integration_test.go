//go:build integration

package enrollment

import (
	"errors"
	"github.com/shapehost/shapebox/internal/qualificationtest"
	"strings"
	"sync"
	"testing"
)

func TestArtifactPolicyReadinessAndDemotion(t *testing.T) {
	for _, reason := range []string{"policy", "heartbeat", "future_heartbeat", "qualification", "certificate", "generation", "revocation", "legacy"} {
		t.Run(reason, func(t *testing.T) {
			s, db, ctx, _, _, identity := enrolled(t)
			cert := leaf(t, identity)
			g := qualificationDigest()
			if _, e := s.Heartbeat(ctx, cert, 1, qualificationCaps(g)); e != nil {
				t.Fatal(e)
			}
			q, e := s.Challenge(ctx, cert, strings.Repeat("1", 32), g)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = s.AcceptQualification(ctx, cert, qualificationReceipt(q)); e != nil {
				t.Fatal(e)
			}
			check := func(state string) {
				t.Helper()
				nodes, e := s.List(ctx, "admin")
				if e != nil || len(nodes) != 1 {
					t.Fatal(nodes, e)
				}
				n := nodes[0]
				if n.State != state || (n.ReadinessScope == "linux_microvm") != (state == "Ready") {
					t.Fatal(n)
				}
			}
			check("Validating")
			a := *qualificationGeneration().Artifacts
			if _, e = s.ApproveArtifacts(ctx, "admin", "wrong-pool", strings.Repeat("2", 32), a); e != nil {
				t.Fatal(e)
			}
			check("Validating")
			changed := a
			changed.Kernel = strings.Repeat("f", 64)
			if _, e = s.ApproveArtifacts(ctx, "admin", "pool", strings.Repeat("3", 32), changed); e != nil {
				t.Fatal(e)
			}
			check("Validating")
			p, e := s.ApproveArtifacts(ctx, "admin", "pool", strings.Repeat("4", 32), a)
			if e != nil {
				t.Fatal(e)
			}
			check("Ready")
			n, e := s.Heartbeat(ctx, cert, 2, qualificationCaps(g))
			if e != nil || n.State != "Ready" {
				t.Fatal(n, e)
			}
			switch reason {
			case "policy":
				e = s.RevokeArtifactPolicy(ctx, "admin", p.ID)
			case "heartbeat":
				_, e = db.ExecContext(ctx, "UPDATE nodes SET last_heartbeat_at=clock_timestamp()-interval '3 minutes'")
			case "future_heartbeat":
				_, e = db.ExecContext(ctx, "UPDATE nodes SET last_heartbeat_at=clock_timestamp()+interval '1 hour' WHERE id=$1", identity.NodeID)
			case "qualification":
				_, e = db.ExecContext(ctx, "UPDATE nodes SET qualification_valid_until=clock_timestamp()-interval '1 second'")
			case "certificate":
				_, e = db.ExecContext(ctx, "UPDATE nodes SET cert_not_after=clock_timestamp()-interval '1 second'")
			case "generation":
				_, e = s.Heartbeat(ctx, cert, 3, qualificationCaps(strings.Repeat("f", 64)))
			case "revocation":
				e = s.Revoke(ctx, "admin", identity.NodeID)
			case "legacy":
				// A historical receipt accepted before artifact binding.
				requalify(t, ctx, db, identity.NodeID, qualificationtest.Requalification{Receipt: `q.receipt #- '{host_generation,artifacts}'`})

			}
			if e != nil {
				t.Fatal(e)
			}
			if reason == "revocation" {
				check("Revoked")
			} else {
				check("Validating")
			}
			if reason == "future_heartbeat" {
				if n, e := s.Heartbeat(ctx, cert, 3, qualificationCaps(g)); e != nil || !n.LinuxSmokeCurrent || n.State != "Ready" {
					t.Fatal("fresh heartbeat did not restore readiness", n, e)
				}
				check("Ready")
			}
		})
	}
}

func TestArtifactPolicyAuthorizationReplayAndConcurrency(t *testing.T) {
	s, db, ctx := fixture(t)
	a := *qualificationGeneration().Artifacts
	key := strings.Repeat("a", 32)
	if _, e := s.ApproveArtifacts(ctx, "viewer", "pool", key, a); !errors.Is(e, ErrUnauthorized) {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	results := make(chan ArtifactPolicy, 4)
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p, e := s.ApproveArtifacts(ctx, "admin", "pool", key, a)
			results <- p
			errs <- e
		}()
	}
	wg.Wait()
	close(results)
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatal(e)
		}
	}
	var id string
	for p := range results {
		if id != "" && id != p.ID {
			t.Fatal("replay changed")
		}
		id = p.ID
	}
	if _, e := s.ApproveArtifacts(ctx, "admin", "other", key, a); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	if _, e := s.ApproveArtifacts(ctx, "admin", "pool", strings.Repeat("b", 32), a); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	if e := s.RevokeArtifactPolicy(ctx, "viewer", id); !errors.Is(e, ErrUnauthorized) {
		t.Fatal(e)
	}
	if e := s.RevokeArtifactPolicy(ctx, "admin", id); e != nil {
		t.Fatal(e)
	}
	p, e := s.ApproveArtifacts(ctx, "admin", "pool", key, a)
	if e != nil || p.RevokedAt == nil {
		t.Fatal("replay reactivated", p, e)
	}
	if e = s.RevokeArtifactPolicy(ctx, "admin", id); e != nil {
		t.Fatal(e)
	}
	if _, e = s.ApproveArtifacts(ctx, "admin", "pool", strings.Repeat("b", 32), a); e != nil {
		t.Fatal(e)
	}
	policies, e := s.ListArtifactPolicies(ctx, "admin")
	if e != nil || len(policies) != 2 {
		t.Fatal(policies, e)
	}
	if _, e = db.ExecContext(ctx, "UPDATE auth_users SET platform_admin=false WHERE id='admin'"); e != nil {
		t.Fatal(e)
	}
	if _, e = s.ListArtifactPolicies(ctx, "admin"); !errors.Is(e, ErrUnauthorized) {
		t.Fatal(e)
	}
	if _, e = s.ApproveArtifacts(ctx, "admin", "pool", key, a); !errors.Is(e, ErrUnauthorized) {
		t.Fatal(e)
	}
	if e = s.RevokeArtifactPolicy(ctx, "admin", id); !errors.Is(e, ErrUnauthorized) {
		t.Fatal(e)
	}
}

// An expired heartbeat and a missing generation both remove readiness.
// Only the latter invalidates the qualification even after a fresh probe.
func TestHeartbeatExpiryAndMissingGenerationRecovery(t *testing.T) {
	s, db, ctx, _, _, identity := enrolled(t)
	cert := leaf(t, identity)
	g := qualificationDigest()
	heartbeat := func(seq int64, caps []byte) {
		t.Helper()
		if _, err := s.Heartbeat(ctx, cert, seq, caps); err != nil {
			t.Fatal(err)
		}
	}
	check := func(seq int64, state string, current, approved bool) {
		t.Helper()
		nodes, err := s.List(ctx, "admin")
		if err != nil || len(nodes) != 1 {
			t.Fatal(nodes, err)
		}
		n := nodes[0]
		if n.Sequence != seq || n.State != state || n.LinuxSmokeCurrent != current || n.ArtifactPolicyApproved != approved {
			t.Fatalf("unexpected inventory at sequence %d: %+v", seq, n)
		}
	}
	qualify := func(key string) {
		t.Helper()
		q, err := s.Challenge(ctx, cert, strings.Repeat(key, 32), g)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.AcceptQualification(ctx, cert, qualificationReceipt(q)); err != nil {
			t.Fatal(err)
		}
	}
	heartbeat(1, qualificationCaps(g))
	qualify("1")
	if _, err := s.ApproveArtifacts(ctx, "admin", "pool", strings.Repeat("2", 32), *qualificationGeneration().Artifacts); err != nil {
		t.Fatal(err)
	}
	check(1, "Ready", true, true)
	if _, err := db.ExecContext(ctx, "UPDATE nodes SET last_heartbeat_at=clock_timestamp()-interval '145 seconds' WHERE id=$1", identity.NodeID); err != nil {
		t.Fatal(err)
	}
	check(1, "Validating", false, true)
	heartbeat(2, qualificationCaps(g))
	check(2, "Ready", true, true)
	heartbeat(3, []byte(`{}`))
	check(3, "Validating", false, false)
	heartbeat(4, qualificationCaps(g))
	check(4, "Validating", false, false)
	qualify("3")
	check(4, "Ready", true, true)
}
