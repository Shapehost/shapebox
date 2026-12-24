//go:build integration

package machines

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

func TestIdleWakeCommitConfirmation(t *testing.T) {
	s, db, ctx, p, c, cp := idleSuspendedFixture(t)
	for _, committed := range []bool{false, true, true} {
		got, err := unconfirmedRelease(t, ctx, s, committed).Wake(ctx, p, execProject, c.MachineID)
		if !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(got).IsZero() {
			t.Fatalf("commit=%v status=%q err=%v", committed, got.Status, err)
		}
		var resuming, bound bool
		var count int
		err = db.QueryRowContext(ctx, `SELECT c.state='resuming', COALESCE(i.wake_checkpoint_id=c.id AND i.wake_operation_id=c.resume_operation_id,false),
 (SELECT count(*) FROM operations WHERE project_id=$1 AND action='machine.resume')
 FROM machine_checkpoints c JOIN machine_idle_policies i ON i.machine_id=c.machine_id WHERE c.id=$2`, execProject, cp.ID).Scan(&resuming, &bound, &count)
		if err != nil || resuming != committed || bound != committed || count > 1 || (count == 1) != committed {
			t.Fatal("wake state", committed, resuming, bound, count, err)
		}
	}
	got, err := s.Wake(ctx, p, execProject, c.MachineID)
	if err != nil || got.Status != "resuming" || got.Checkpoint == nil || got.Checkpoint.ID != cp.ID || got.Checkpoint.ResumeCommand == nil {
		t.Fatal("confirmed wake", err)
	}
	var id string
	if err := db.QueryRowContext(ctx, `SELECT wake_operation_id FROM machine_idle_policies WHERE machine_id=$1`, c.MachineID).Scan(&id); err != nil || id != got.Checkpoint.ResumeCommand.OperationID {
		t.Fatal("retry changed operation", id, err)
	}
}

// Hold the machine or lease lock through expiry, or an uncommitted demotion
// through authorization. Verify the wait before releasing the gate.
func TestIdleQueuedAuthority(t *testing.T) {
	for _, scenario := range []string{"expiry", "demotion", "lease expiry", "lease deadline"} {
		t.Run(scenario, func(t *testing.T) {
			s, db, ctx, _, c, _ := execStoreFixture(t)
			p := terminalTestPrincipal(t, db, ctx, "operator")
			lease, err := s.AcquireKeepalive(ctx, p, execProject, c.MachineID, "prior", 60)
			if err != nil {
				t.Fatal(err)
			}
			gate, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer gate.Rollback()
			var pid int
			if err := gate.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
				t.Fatal(err)
			}
			switch scenario {
			case "expiry", "lease expiry", "lease deadline":
				if scenario == "lease deadline" {
					// Commit the shorter deadline before taking the lock. The
					// blocker must not create a new tuple when it releases it.
					if err := db.QueryRowContext(ctx, `UPDATE machine_keepalive_leases SET expires_at=clock_timestamp()+interval '1 second' WHERE id=$1 RETURNING expires_at`, lease.ID).Scan(&lease.ExpiresAt); err != nil {
						t.Fatal(err)
					}
				}
				if scenario != "expiry" {
					if _, err := gate.ExecContext(ctx, `SELECT id FROM machine_keepalive_leases WHERE id=$1 FOR UPDATE`, lease.ID); err != nil {
						t.Fatal(err)
					}
				} else if err := idleLock(ctx, gate, c.MachineID); err != nil {
					t.Fatal(err)
				}
				if scenario != "lease deadline" {
					if _, err := db.ExecContext(ctx, `UPDATE auth_sessions SET expires_at=clock_timestamp()+interval '1 second' WHERE id=$1`, p.SessionID); err != nil {
						t.Fatal(err)
					}
				}
			case "demotion":
				if _, err := gate.ExecContext(ctx, `UPDATE project_memberships SET role='viewer' WHERE project_id=$1 AND user_id=$2`, execProject, p.User.ID); err != nil {
					t.Fatal(err)
				}
			}
			actions := map[string]func() error{
				"wake":    func() error { _, err := s.Wake(ctx, p, execProject, c.MachineID); return err },
				"renew":   func() error { _, err := s.RenewKeepalive(ctx, p, execProject, c.MachineID, lease.ID, 300); return err },
				"acquire": func() error { _, err := s.AcquireKeepalive(ctx, p, execProject, c.MachineID, "new", 60); return err },
				"activity": func() error {
					return s.RecordApplicationActivity(ctx, p, execProject, c.MachineID, "editor", c.Generation, 1)
				},
				"policy": func() error {
					_, err := s.SetIdlePolicy(ctx, p, execProject, c.MachineID, IdlePolicy{1, 60, 0})
					return err
				},
			}
			if scenario == "lease expiry" || scenario == "lease deadline" {
				actions = map[string]func() error{"renew": actions["renew"]}
			}
			type result struct {
				name string
				err  error
			}
			done := make(chan result, len(actions))
			for name, action := range actions {
				go func() { done <- result{name, action()} }()
			}
			for {
				var waiting int
				if err := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity WHERE application_name=current_setting('application_name') AND $1=ANY(pg_blocking_pids(pid))`, pid).Scan(&waiting); err != nil {
					t.Fatal(err)
				}
				if waiting == len(actions) {
					break
				}
				select {
				case early := <-done:
					t.Fatal("request missed contention", early)
				case <-time.After(5 * time.Millisecond):
				}
			}
			want := ErrUnauthorized
			if scenario == "lease deadline" {
				want = ErrConflict
				var live bool
				if err := db.QueryRowContext(ctx, `SELECT clock_timestamp() < $1`, lease.ExpiresAt).Scan(&live); err != nil || !live {
					t.Fatal("renewal must queue before the lease expires", err)
				}
				if _, err := db.ExecContext(ctx, `SELECT pg_sleep(GREATEST(0,EXTRACT(EPOCH FROM $1::timestamptz-clock_timestamp()))+0.01)`, lease.ExpiresAt); err != nil {
					t.Fatal(err)
				}
				if err := db.QueryRowContext(ctx, `SELECT $1::timestamptz <= clock_timestamp() AND clock_timestamp() < expires_at FROM auth_sessions WHERE id=$2`, lease.ExpiresAt, p.SessionID).Scan(&live); err != nil || !live {
					t.Fatal("expected expired lease and live session", err)
				}
			} else if scenario != "demotion" {
				if _, err := db.ExecContext(ctx, `SELECT pg_sleep(GREATEST(0,EXTRACT(EPOCH FROM expires_at-clock_timestamp()))+0.01) FROM auth_sessions WHERE id=$1`, p.SessionID); err != nil {
					t.Fatal(err)
				}
			}
			if err := gate.Commit(); err != nil {
				t.Fatal(err)
			}
			for range actions {
				r := <-done
				if !errors.Is(r.err, want) {
					t.Errorf("%s returned %v", r.name, r.err)
				}
			}
			var intact bool
			if err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM machine_keepalive_leases WHERE machine_id=$1)=1
 AND NOT EXISTS(SELECT FROM machine_idle_policies WHERE machine_id=$1)
 AND NOT EXISTS(SELECT FROM machine_activity_reporters WHERE machine_id=$1)
 AND EXISTS(SELECT FROM machine_keepalive_leases WHERE id=$2 AND expires_at=$3)`, c.MachineID, lease.ID, lease.ExpiresAt).Scan(&intact); err != nil || !intact {
				t.Error("idle state changed", err)
			}
		})
	}
}

func TestIdleWakeExpiryBehindCapacityLock(t *testing.T) {
	testIdleWakeExpiry(t, "capacity")
}

func TestIdleWakeExpiryBehindAuditLock(t *testing.T) {
	testIdleWakeExpiry(t, "audit")
}

func TestIdleWakeExpiryBeforeCapacityRefusal(t *testing.T) {
	testIdleWakeExpiry(t, "maintenance")
}

func testIdleWakeExpiry(t *testing.T, stage string) {
	t.Helper()
	s, db, ctx, p, c, cp := idleSuspendedFixture(t)
	gate, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Rollback()
	var pid int
	switch stage {
	case "audit":
		err = gate.QueryRowContext(ctx, `SELECT pg_backend_pid() FROM audit_chain_head FOR UPDATE`).Scan(&pid)
	case "maintenance":
		err = gate.QueryRowContext(ctx, `UPDATE node_capacities SET maintenance=true WHERE node_id=$1 RETURNING pg_backend_pid()`, c.NodeID).Scan(&pid)
	default:
		err = gate.QueryRowContext(ctx, `SELECT pg_backend_pid() FROM node_capacities WHERE node_id=$1 FOR UPDATE`, c.NodeID).Scan(&pid)
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE auth_sessions SET expires_at=clock_timestamp()+interval '1 second' WHERE id=$1`, p.SessionID); err != nil {
		t.Fatal(err)
	}
	type answer struct {
		wake WakeResult
		err  error
	}
	done := make(chan answer, 1)
	go func() { v, e := s.Wake(ctx, p, execProject, c.MachineID); done <- answer{v, e} }()
	for {
		var waiting bool
		if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity WHERE application_name=current_setting('application_name') AND $1=ANY(pg_blocking_pids(pid)))`, pid).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case early := <-done:
			t.Fatal("wake missed lock", stage, early.wake.Status, early.err)
		case <-time.After(5 * time.Millisecond):
		}
	}
	if _, err := db.ExecContext(ctx, `SELECT pg_sleep(GREATEST(0,EXTRACT(EPOCH FROM expires_at-clock_timestamp()))+0.01) FROM auth_sessions WHERE id=$1`, p.SessionID); err != nil {
		t.Fatal(err)
	}
	if err := gate.Commit(); err != nil {
		t.Fatal(err)
	}
	got := <-done
	if !errors.Is(got.err, ErrUnauthorized) || !reflect.ValueOf(got.wake).IsZero() {
		t.Fatal(got.wake.Status, got.err)
	}
	var intact bool
	if err := db.QueryRowContext(ctx, `SELECT c.state='suspended' AND c.resume_operation_id IS NULL AND i.wake_operation_id IS NULL AND i.wake_checkpoint_id IS NULL
 AND EXISTS(SELECT FROM machine_checkpoint_reservations WHERE checkpoint_id=c.id AND released_at IS NULL)
 AND NOT EXISTS(SELECT FROM audit_events WHERE target_id=c.machine_id AND action='machine.resume')
 AND NOT EXISTS(SELECT FROM operations WHERE project_id=$1 AND action='machine.resume')
 FROM machine_checkpoints c JOIN machine_idle_policies i ON i.machine_id=c.machine_id WHERE c.id=$2`, execProject, cp.ID).Scan(&intact); err != nil || !intact {
		t.Fatal("expired wake consumed suspension", err)
	}
	if stage == "maintenance" {
		if _, err := db.ExecContext(ctx, `UPDATE node_capacities SET maintenance=false WHERE node_id=$1`, c.NodeID); err != nil {
			t.Fatal(err)
		}
	}
	fresh := terminalTestPrincipal(t, db, ctx, "operator")
	if r, err := s.Wake(ctx, fresh, execProject, c.MachineID); err != nil || r.Status != "resuming" {
		t.Fatal("fresh session could not wake", err)
	}
	var events int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE target_id=$1 AND action='machine.resume' AND auth_session_id=$2`, c.MachineID, fresh.SessionID).Scan(&events); err != nil || events != 1 {
		t.Fatal("expected one fresh wake audit event", events, err)
	}
}
