//go:build integration

package machines

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/enrollment"
)

// revokeGateState is what a node revoke writes: the node's revocation, the
// node.revoke audit events, the hold records and every checkpoint hold.
func revokeGateState(t *testing.T, ctx context.Context, db *sql.DB, node string) string {
	t.Helper()
	var raw string
	if e := db.QueryRowContext(ctx, `SELECT jsonb_build_array(
 (SELECT revoked_at IS NOT NULL FROM nodes WHERE id=$1),
 (SELECT count(*) FROM audit_events WHERE action='node.revoke' AND target_id=$1),
 (SELECT jsonb_agg(to_jsonb(h)) FROM node_revoke_checkpoint_holds h),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY r.checkpoint_id) FROM machine_checkpoint_reservations r))::text`, node).Scan(&raw); e != nil {
		t.Fatal(e)
	}
	return raw
}

// revokeRecord returns the node's hold record, or ok false when it has none.
func revokeRecord(t *testing.T, ctx context.Context, db *sql.DB, node string) (basis, actor string, holds, disk int64, ok bool) {
	t.Helper()
	e := db.QueryRowContext(ctx, `SELECT basis,actor_id,checkpoint_holds+cold_source_holds+resume_copy_holds,checkpoint_disk_mib+cold_source_disk_mib+resume_copy_disk_mib FROM node_revoke_checkpoint_holds WHERE node_id=$1`, node).Scan(&basis, &actor, &holds, &disk)
	if errors.Is(e, sql.ErrNoRows) {
		return "", "", 0, 0, false
	}
	if e != nil {
		t.Fatal(e)
	}
	return basis, actor, holds, disk, true
}

// revokeAudit returns the reason and details of the node's node.revoke event.
func revokeAudit(t *testing.T, ctx context.Context, db *sql.DB, node string) (string, map[string]any) {
	t.Helper()
	var reason string
	var raw []byte
	if e := db.QueryRowContext(ctx, `SELECT reason_code,details FROM audit_events WHERE action='node.revoke' AND target_id=$1`, node).Scan(&reason, &raw); e != nil {
		t.Fatal(e)
	}
	details := map[string]any{}
	if e := json.Unmarshal(raw, &details); e != nil {
		t.Fatal(e)
	}
	return reason, details
}

// suspendedHold admits a suspend, the checkpoint hold that only a node
// receipt releases, and returns the checkpoint and its reserved MiB.
func suspendedHold(t *testing.T, s *Store, db *sql.DB, ctx context.Context, machine string) (CheckpointOperation, int64) {
	t.Helper()
	r, _, e := s.Suspend(ctx, "operator", execProject, machine, "suspend")
	if e != nil {
		t.Fatal(e)
	}
	var disk int64
	if e = db.QueryRowContext(ctx, `SELECT disk_mib FROM machine_checkpoint_reservations WHERE checkpoint_id=$1 AND released_at IS NULL`, r.ID).Scan(&disk); e != nil || disk <= 0 {
		t.Fatal("no checkpoint hold", disk, e)
	}
	return r, disk
}

// CKP-104 option B with the revoke gate (owner decision 2026-12-05): a node
// revoke is refused while the node still holds checkpoint storage, unless the
// administrator accepts the leak, which is recorded with the revoke; a
// compromised revoke is never refused and records the holds it left.
func TestNodeRevokeCheckpointHoldGate(t *testing.T) {
	t.Run("no_holds", func(t *testing.T) {
		_, db, ctx, _, c, _ := execStoreFixture(t)
		got, e := enrollment.NewStore(db, nil).RevokeNode(ctx, "admin", c.NodeID, enrollment.RevokeRequest{Reason: "decommission"})
		if e != nil || got.Leak != nil {
			t.Fatal("revoke without holds", got, e)
		}
		if _, _, _, _, ok := revokeRecord(t, ctx, db, c.NodeID); ok {
			t.Fatal("hold record written without holds")
		}
		reason, details := revokeAudit(t, ctx, db, c.NodeID)
		if _, leak := details["checkpoint_hold_leak"]; reason != "decommission" || leak || details["checkpoint_holds"] != nil {
			t.Fatal("audit", reason, details)
		}
	})
	t.Run("refused_then_settled", func(t *testing.T) {
		s, db, ctx, _, c, _ := execStoreFixture(t)
		r, disk := suspendedHold(t, s, db, ctx, c.MachineID)
		nodes := enrollment.NewStore(db, nil)
		before := revokeGateState(t, ctx, db, c.NodeID)
		for _, reason := range []string{"", "decommission", "other"} {
			_, e := nodes.RevokeNode(ctx, "admin", c.NodeID, enrollment.RevokeRequest{Reason: reason})
			var refused *enrollment.CheckpointHoldsError
			if !errors.As(e, &refused) || !errors.Is(e, enrollment.ErrConflict) || refused.NodeID != c.NodeID {
				t.Fatal("revoke with a checkpoint hold not refused", reason, e)
			}
			if n, d := refused.Total(); n != 1 || d != disk || len(refused.Holds) != len(enrollment.CheckpointHoldKinds) || refused.Holds[0] != (enrollment.CheckpointHoldCount{Kind: "checkpoint", Count: 1, DiskMiB: disk}) {
				t.Fatalf("refusal counts %+v", refused.Holds)
			}
			if revokeGateState(t, ctx, db, c.NodeID) != before {
				t.Fatal("refused revoke wrote rows", reason)
			}
		}
		if e := nodes.Revoke(ctx, "admin", c.NodeID); !errors.Is(e, enrollment.ErrConflict) {
			t.Fatal("Revoke bypassed the gate", e)
		}
		// A non-administrator is refused before any count.
		if _, e := nodes.RevokeNode(ctx, "operator", c.NodeID, enrollment.RevokeRequest{AcceptCheckpointHoldLeak: true}); !errors.Is(e, enrollment.ErrUnauthorized) {
			t.Fatal("non-administrator", e)
		}
		// Settled by its own release, the node revokes as before.
		if _, _, e := s.CancelCheckpointDiscovery(ctx, "operator", execProject, r.ID, "cancel"); e != nil {
			t.Fatal(e)
		}
		got, e := nodes.RevokeNode(ctx, "admin", c.NodeID, enrollment.RevokeRequest{})
		if e != nil || got.Leak != nil {
			t.Fatal("revoke after settling", got, e)
		}
		if _, _, _, _, ok := revokeRecord(t, ctx, db, c.NodeID); ok {
			t.Fatal("hold record written after settling")
		}
	})
	t.Run("accepted", func(t *testing.T) {
		s, db, ctx, _, c, _ := execStoreFixture(t)
		r, disk := suspendedHold(t, s, db, ctx, c.MachineID)
		nodes := enrollment.NewStore(db, nil)
		got, e := nodes.RevokeNode(ctx, "admin", c.NodeID, enrollment.RevokeRequest{Reason: "decommission", AcceptCheckpointHoldLeak: true})
		if e != nil || got.Leak == nil || got.Leak.Basis != enrollment.HoldLeakAccepted || got.Leak.Count != 1 || got.Leak.DiskMiB != disk {
			t.Fatal("accepted revoke", got, e)
		}
		basis, actor, holds, recorded, ok := revokeRecord(t, ctx, db, c.NodeID)
		if !ok || basis != "accepted" || actor != "admin" || holds != 1 || recorded != disk {
			t.Fatal("record", basis, actor, holds, recorded, ok)
		}
		var at time.Time
		if e = db.QueryRowContext(ctx, `SELECT h.recorded_at FROM node_revoke_checkpoint_holds h JOIN nodes n ON n.id=h.node_id WHERE h.node_id=$1 AND h.recorded_at>=n.revoked_at`, c.NodeID).Scan(&at); e != nil {
			t.Fatal("record time", e)
		}
		reason, details := revokeAudit(t, ctx, db, c.NodeID)
		if reason != "decommission" || details["checkpoint_hold_leak"] != "accepted" || details["checkpoint_holds"] != float64(1) || details["checkpoint_hold_disk_mib"] != float64(disk) {
			t.Fatal("audit", reason, details)
		}
		// The holds stay charged: nothing is released.
		var released bool
		if e = db.QueryRowContext(ctx, `SELECT released_at IS NOT NULL FROM machine_checkpoint_reservations WHERE checkpoint_id=$1`, r.ID).Scan(&released); e != nil || released {
			t.Fatal("accepted revoke released the hold", e)
		}
		// A repeated revoke changes and records nothing.
		state := revokeGateState(t, ctx, db, c.NodeID)
		if got, e = nodes.RevokeNode(ctx, "admin", c.NodeID, enrollment.RevokeRequest{}); e != nil || got.Leak != nil || revokeGateState(t, ctx, db, c.NodeID) != state {
			t.Fatal("repeated revoke", got, e)
		}
	})
	t.Run("compromised_exempt", func(t *testing.T) {
		s, db, ctx, _, c, _ := execStoreFixture(t)
		_, disk := suspendedHold(t, s, db, ctx, c.MachineID)
		got, e := enrollment.NewStore(db, nil).RevokeNode(ctx, "admin", c.NodeID, enrollment.RevokeRequest{Reason: "compromised"})
		if e != nil || got.Leak == nil || got.Leak.Basis != enrollment.HoldLeakCompromised || got.Leak.Count != 1 {
			t.Fatal("compromised revoke", got, e)
		}
		if basis, actor, holds, recorded, ok := revokeRecord(t, ctx, db, c.NodeID); !ok || basis != "compromised" || actor != "admin" || holds != 1 || recorded != disk {
			t.Fatal("record", basis, actor, holds, recorded, ok)
		}
		reason, details := revokeAudit(t, ctx, db, c.NodeID)
		if reason != "compromised" || details["checkpoint_hold_leak"] != "compromised" || details["checkpoint_holds"] != float64(1) {
			t.Fatal("audit", reason, details)
		}
	})
	// The gate counts under the node row lock that every hold-creating
	// admission takes. Both orders of a suspend racing a revoke are decided
	// by that lock: an admission that holds it first commits its hold, which
	// the revoke then counts; a revoke that holds it first commits, and the
	// admission then sees the node revoked.
	race := func(t *testing.T, suspendFirst bool) {
		s, db, ctx, _, c, _ := execStoreFixture(t)
		nodes := enrollment.NewStore(db, nil)
		blocker, e := db.BeginTx(ctx, nil)
		if e != nil {
			t.Fatal(e)
		}
		defer blocker.Rollback()
		if _, e = blocker.ExecContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, c.NodeID); e != nil {
			t.Fatal(e)
		}
		waitFor := func(n int) {
			t.Helper()
			deadline := time.Now().Add(20 * time.Second)
			for {
				var waiting int
				if e := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND application_name=current_setting('application_name') AND wait_event_type='Lock' AND pid<>pg_backend_pid()`).Scan(&waiting); e != nil {
					t.Fatal(e)
				}
				if waiting >= n {
					return
				}
				if time.Now().After(deadline) {
					t.Fatal("waiters", waiting, "want", n)
				}
				time.Sleep(10 * time.Millisecond)
			}
		}
		bounded, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		suspended, revoked := make(chan error, 1), make(chan error, 1)
		suspend := func() { _, _, e := s.Suspend(bounded, "operator", execProject, c.MachineID, "suspend"); suspended <- e }
		revoke := func() {
			_, e := nodes.RevokeNode(bounded, "admin", c.NodeID, enrollment.RevokeRequest{Reason: "decommission"})
			revoked <- e
		}
		if suspendFirst {
			go suspend()
			waitFor(1)
			go revoke()
		} else {
			go revoke()
			waitFor(1)
			go suspend()
		}
		waitFor(2)
		if e = blocker.Rollback(); e != nil {
			t.Fatal(e)
		}
		suspendErr, revokeErr := <-suspended, <-revoked
		var holds int
		if e = db.QueryRowContext(ctx, `SELECT count(*) FROM machine_checkpoint_reservations WHERE node_id=$1 AND released_at IS NULL`, c.NodeID).Scan(&holds); e != nil {
			t.Fatal(e)
		}
		var isRevoked bool
		if e = db.QueryRowContext(ctx, `SELECT revoked_at IS NOT NULL FROM nodes WHERE id=$1`, c.NodeID).Scan(&isRevoked); e != nil {
			t.Fatal(e)
		}
		var refused *enrollment.CheckpointHoldsError
		if suspendFirst {
			if suspendErr != nil || !errors.As(revokeErr, &refused) || holds != 1 || isRevoked {
				t.Fatal("suspend first: suspend", suspendErr, "revoke", revokeErr, "holds", holds, "revoked", isRevoked)
			}
			if n, _ := refused.Total(); n != 1 {
				t.Fatal("revoke counted", refused.Holds)
			}
		} else if revokeErr != nil || !errors.Is(suspendErr, ErrConflict) || holds != 0 || !isRevoked {
			t.Fatal("revoke first: revoke", revokeErr, "suspend", suspendErr, "holds", holds, "revoked", isRevoked)
		}
		if _, _, _, _, ok := revokeRecord(t, ctx, db, c.NodeID); ok {
			t.Fatal("hold record written by a race")
		}
	}
	t.Run("race_suspend_first", func(t *testing.T) { race(t, true) })
	t.Run("race_revoke_first", func(t *testing.T) { race(t, false) })
}
