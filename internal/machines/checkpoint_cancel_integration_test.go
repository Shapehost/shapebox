//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"strings"
	"sync"
	"testing"
	"time"
)

func cancelDiscoveryResult(r CheckpointOperation) hostruntime.CheckpointDiscoveryResult {
	h := strings.Repeat("e", 64)
	compat := checkpoint.Compatibility{Architecture: "amd64", HostID: "lab", HostBootID: "01234567-89ab-cdef-0123-456789abcdee", HostKernel: "6.8", CPUFingerprintSHA256: h, MicrocodeFingerprintSHA256: h, FirecrackerVersion: "1.16.0", JailerVersion: "1.16.0", DeviceLayoutSHA256: h}
	return hostruntime.CheckpointDiscoveryResult{Version: 1, Discovery: r.Discovery, RequestSHA256: r.Discovery.SHA256(), Compatibility: compat, ProfileSHA256: r.Discovery.Source.ProfileSHA256, GuestBootID: r.Discovery.Source.GuestBootID, ObservedAt: r.Discovery.IssuedAt}
}
func TestCheckpointDiscoveryCancellationAuthorityAndHolds(t *testing.T) {
	testCheckpointDiscoveryCancellation(t, false)
}

func TestCheckpointDiscoveryCancellationCommitFailure(t *testing.T) {
	testCheckpointDiscoveryCancellation(t, true)
}

func testCheckpointDiscoveryCancellation(t *testing.T, inject bool) {
	s, db, ctx, cert, current, template := execStoreFixture(t)
	peer := execStoreMachine(t, s, ctx, cert, template, "cancel-peer")
	r, _, e := s.Suspend(ctx, "operator", execProject, current.MachineID, "cancel-source")
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.CancelCheckpointDiscovery(ctx, "viewer", execProject, r.ID, "cancel"); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("viewer", e)
	}
	if _, e = s.AuthorizeCheckpointDiscovery(ctx, cert, r.ID, r.Discovery.SHA256()); e != nil {
		t.Fatal("read-only grant", e)
	}
	oldHash := r.Discovery.SHA256()
	r.Discovery.IssuedAt = r.Discovery.IssuedAt.Add(-2 * time.Minute)
	r.Discovery.ExpiresAt = r.Discovery.ExpiresAt.Add(-2 * time.Minute)
	raw, _ := json.Marshal(r.Discovery)
	if _, e = db.ExecContext(ctx, `UPDATE machine_checkpoints SET discovery=$2,discovery_expires_at=$3 WHERE id=$1`, r.ID, string(raw), r.Discovery.ExpiresAt); e != nil {
		t.Fatal(e)
	}
	r, _, e = s.RefreshCheckpointDiscovery(ctx, "operator", execProject, r.ID, r.Discovery.SHA256())
	if e != nil {
		t.Fatal("refresh before cancellation", e)
	}
	// The cancellation operation is created in this transaction. Track the
	// original suspend, whose cancellation is part of that same commit.
	done := checkpointCommitStatus(t, ctx, s, inject, r.Discovery.Source.SuspendOperationID, "canceled", func(store *Store) (CheckpointOperation, bool, error) {
		return store.CancelCheckpointDiscovery(ctx, "operator", execProject, r.ID, "cancel")
	})
	if done.State != "retired" || done.ID != r.ID {
		t.Fatal("unexpected cancellation result", done.ID, done.State)
	}
	canceled := wantAudit(t, ctx, db, "checkpoint.discovery.cancel", "operator", execProject, r.ID, "")
	if canceled.Outcome != "succeeded" || canceled.Operation == "" || done.AdmissionOperationID != canceled.Operation || detail(canceled, "machine_id") != current.MachineID || detail(canceled, "suspend_operation_id") != r.Discovery.Source.SuspendOperationID {
		t.Fatal("discovery cancel event", canceled)
	}
	proof, err := s.CheckpointDiscoveryCancellation(ctx, cert, r.ID, oldHash)
	if err != nil || !proof.Canceled || proof.SourceOperationID != current.OperationID || proof.DiscoverySHA256 != oldHash {
		t.Fatal("historical challenge cancellation proof", proof, err)
	}
	var desired, observed, operation, status string
	var generation int64
	if e = db.QueryRowContext(ctx, `SELECT desired_state,observed_state,current_operation_id,generation FROM machines WHERE id=$1`, current.MachineID).Scan(&desired, &observed, &operation, &generation); e != nil || desired != "running" || observed != "running" || operation != current.OperationID || generation != current.Generation {
		t.Fatal("runtime altered", e, desired, observed)
	}
	if e = db.QueryRowContext(ctx, `SELECT status FROM operations WHERE id=$1`, r.Discovery.Source.SuspendOperationID).Scan(&status); e != nil || status != "canceled" {
		t.Fatal("cancel audit", status, e)
	}
	var events int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM outbox_events e JOIN operations o ON o.id=e.operation_id WHERE e.operation_id=$1 AND e.event_type='operation.transitioned' AND e.operation_revision=o.revision AND e.payload=o.observed_state AND e.payload->>'kind'='checkpoint_discovery_cancellation'`, r.Discovery.Source.SuspendOperationID).Scan(&events); e != nil || events != 1 {
		t.Fatal("original operation cancellation event", events, e)
	}
	var held bool
	for _, id := range []string{current.MachineID, peer.MachineID} {
		if e = db.QueryRowContext(ctx, `SELECT released_at IS NULL AND compute_released_at IS NULL AND disk_released_at IS NULL FROM machine_reservations WHERE machine_id=$1`, id).Scan(&held); e != nil || !held {
			t.Fatal("machine hold altered", e)
		}
	}
	if e = db.QueryRowContext(ctx, `SELECT released_at IS NULL FROM machine_checkpoint_reservations WHERE checkpoint_id=$1`, r.ID).Scan(&held); e != nil || held {
		t.Fatal("unused checkpoint held", e)
	}
	if _, _, e = s.CompleteCheckpointDiscovery(ctx, cert, cancelDiscoveryResult(r)); !errors.Is(e, ErrConflict) {
		t.Fatal("late result", e)
	}
	if _, e = s.AuthorizeCheckpointDiscovery(ctx, cert, r.ID, r.Discovery.SHA256()); !errors.Is(e, ErrConflict) {
		t.Fatal("late authority", e)
	}
	if _, _, e = s.RefreshCheckpointDiscovery(ctx, "operator", execProject, r.ID, r.Discovery.SHA256()); !errors.Is(e, ErrConflict) {
		t.Fatal("late refresh", e)
	}
	newer, _, e := s.Suspend(ctx, "operator", execProject, current.MachineID, "newer")
	if e != nil {
		t.Fatal(e)
	}
	if again, replay, e := s.CancelCheckpointDiscovery(ctx, "operator", execProject, r.ID, "cancel"); e != nil || !replay || again.AdmissionOperationID != canceled.Operation {
		t.Fatal("historical replay", e)
	}
	if _, _, e = s.CancelCheckpointDiscovery(ctx, "operator", execProject, newer.ID, "cancel"); !errors.Is(e, ErrConflict) {
		t.Fatal("key rebound", e)
	}
	if n := len(auditEvents(t, ctx, db, "checkpoint.discovery.cancel", r.ID)) + len(auditEvents(t, ctx, db, "checkpoint.discovery.cancel", newer.ID)); n != 1 {
		t.Fatal("replayed or refused cancel recorded an event", n)
	}
	if e = db.QueryRowContext(ctx, `SELECT released_at IS NULL FROM machine_checkpoint_reservations WHERE checkpoint_id=$1`, newer.ID).Scan(&held); e != nil || !held {
		t.Fatal("newer hold released", e)
	}
}
func TestCheckpointDiscoveryCancellationRaces(t *testing.T) {
	for _, mode := range []string{"cancel-first", "issue-first", "concurrent", "two-cancel"} {
		t.Run(mode, func(t *testing.T) {
			s, db, ctx, cert, c, _ := execStoreFixture(t)
			r, _, e := s.Suspend(ctx, "operator", execProject, c.MachineID, "suspend")
			if e != nil {
				t.Fatal(e)
			}
			cancel := func() error {
				_, _, err := s.CancelCheckpointDiscovery(ctx, "operator", execProject, r.ID, "cancel")
				return err
			}
			issue := func() error {
				_, _, err := s.CompleteCheckpointDiscovery(ctx, cert, cancelDiscoveryResult(r))
				return err
			}
			var a, b error
			switch mode {
			case "cancel-first":
				a = cancel()
				b = issue()
			case "issue-first":
				a = issue()
				b = cancel()
			case "concurrent", "two-cancel":
				var wg sync.WaitGroup
				wg.Add(2)
				start := make(chan struct{})
				go func() { defer wg.Done(); <-start; a = cancel() }()
				go func() {
					defer wg.Done()
					<-start
					if mode == "two-cancel" {
						_, _, b = s.CancelCheckpointDiscovery(ctx, "operator", execProject, r.ID, "other")
					} else {
						b = issue()
					}
				}()
				close(start)
				wg.Wait()
			}
			if (a == nil) == (b == nil) {
				t.Fatal("not exactly one winner", a, b)
			}
			if a != nil && !errors.Is(a, ErrConflict) || b != nil && !errors.Is(b, ErrConflict) {
				t.Fatal("unexpected error", a, b)
			}
			var state string
			var issued, held bool
			if e = db.QueryRowContext(ctx, `SELECT c.state,c.suspend_command IS NOT NULL,r.released_at IS NULL FROM machine_checkpoints c JOIN machine_checkpoint_reservations r ON r.checkpoint_id=c.id WHERE c.id=$1`, r.ID).Scan(&state, &issued, &held); e != nil {
				t.Fatal(e)
			}
			if state == "retired" {
				if issued || held {
					t.Fatal("cancellation released issued mutation")
				}
			} else if state != "suspending" || !issued || !held {
				t.Fatal("issued mutation not held")
			}
			// Exactly the winning cancel is recorded, and the concurrent
			// writers leave a verifiable chain.
			want := 0
			if state == "retired" {
				want = 1
			}
			if n := len(auditEvents(t, ctx, db, "checkpoint.discovery.cancel", r.ID)); n != want {
				t.Fatal("cancel events", n, want)
			}
			auditChainVerifies(t, ctx, db)
		})
	}
}
