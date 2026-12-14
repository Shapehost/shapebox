//go:build integration

package machines

import (
	"context"
	"database/sql"
	"errors"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestIdlePolicyDBIntervalLeaseAndPassiveReads(t *testing.T) {
	s, db, ctx, _, c, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	state, e := s.SetIdlePolicy(ctx, p, execProject, c.MachineID, IdlePolicy{1, 60, 120})
	if e != nil {
		t.Fatal(e)
	}
	if state.IdleDeadline == nil || state.MaxRuntimeDeadline == nil {
		t.Fatal("missing DB interval")
	}
	if state.MaxRuntimeDeadline.Sub(*state.IdleDeadline) > time.Minute || state.MaxRuntimeDeadline.Sub(*state.IdleDeadline) < 59*time.Second {
		t.Fatal("interval mismatch")
	}
	same, e := s.GetIdlePolicy(ctx, p, execProject, c.MachineID)
	if e != nil || !same.LastActivityAt.Equal(*state.LastActivityAt) {
		t.Fatal("passive read changed activity", e)
	}
	lease, e := s.AcquireKeepalive(ctx, p, execProject, c.MachineID, "lease", 60)
	if e != nil {
		t.Fatal(e)
	}
	replay, e := s.AcquireKeepalive(ctx, p, execProject, c.MachineID, "lease", 60)
	if e != nil || replay.ID != lease.ID || !replay.ExpiresAt.Equal(lease.ExpiresAt) {
		t.Fatal("lease replay extended", e)
	}
	if _, e = db.ExecContext(ctx, `WITH interval_update AS (UPDATE machine_running_intervals SET accepted_at=clock_timestamp()-interval '90 seconds' WHERE machine_id=$1) UPDATE machine_idle_policies SET last_activity_at=clock_timestamp()-interval '90 seconds' WHERE machine_id=$1`, c.MachineID); e != nil {
		t.Fatal(e)
	}
	if e = s.reconcileIdleMachine(ctx, execProject, c.MachineID); e != nil {
		t.Fatal(e)
	}
	var desired string
	if e = db.QueryRowContext(ctx, `SELECT desired_state FROM machines WHERE id=$1`, c.MachineID).Scan(&desired); e != nil || desired != "running" {
		t.Fatal("lease did not protect idle", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE machine_running_intervals SET accepted_at=clock_timestamp()-interval '130 seconds' WHERE machine_id=$1`, c.MachineID); e != nil {
		t.Fatal(e)
	}
	if e = s.reconcileIdleMachine(ctx, execProject, c.MachineID); e != nil {
		t.Fatal(e)
	}
	state, e = s.GetIdlePolicy(ctx, p, execProject, c.MachineID)
	if e != nil || state.SuspensionReason != "max_runtime" {
		t.Fatal("lease overrode max", state, e)
	}
	wake, e := s.Wake(ctx, p, execProject, c.MachineID)
	if e != nil || wake.Status != "resume_required" {
		t.Fatal(wake, e)
	}
}
func TestIdleActivityAndSuspendSerialize(t *testing.T) {
	s, db, ctx, _, c, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	if _, e := s.SetIdlePolicy(ctx, p, execProject, c.MachineID, IdlePolicy{1, 60, 0}); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `WITH interval_update AS (UPDATE machine_running_intervals SET accepted_at=clock_timestamp()-interval '90 seconds' WHERE machine_id=$1) UPDATE machine_idle_policies SET last_activity_at=clock_timestamp()-interval '90 seconds' WHERE machine_id=$1`, c.MachineID); e != nil {
		t.Fatal(e)
	}
	gate := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	var activity, decision error
	go func() {
		defer wg.Done()
		<-gate
		activity = s.RecordActivity(ctx, p, execProject, c.MachineID, c.Generation)
	}()
	go func() { defer wg.Done(); <-gate; decision = s.reconcileIdleMachine(ctx, execProject, c.MachineID) }()
	close(gate)
	wg.Wait()
	if decision != nil {
		t.Fatal(decision)
	}
	var desired string
	db.QueryRowContext(ctx, `SELECT desired_state FROM machines WHERE id=$1`, c.MachineID).Scan(&desired)
	if activity == nil && desired != "running" {
		t.Fatal("accepted activity lost race")
	}
	if activity != nil && !errors.Is(activity, ErrConflict) {
		t.Fatal(activity)
	}
}
func TestIdleLeaseRevocationAndViewerDenial(t *testing.T) {
	s, db, ctx, _, c, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	viewer := terminalTestPrincipal(t, db, ctx, "viewer")
	if _, e := s.SetIdlePolicy(ctx, viewer, execProject, c.MachineID, IdlePolicy{1, 60, 0}); !errors.Is(e, ErrUnauthorized) {
		t.Fatal(e)
	}
	if _, e := s.SetIdlePolicy(ctx, p, execProject, c.MachineID, IdlePolicy{1, 60, 0}); e != nil {
		t.Fatal(e)
	}
	lease, e := s.AcquireKeepalive(ctx, p, execProject, c.MachineID, "lease", 60)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE auth_sessions SET revoked_at=clock_timestamp() WHERE id=$1`, p.SessionID); e != nil {
		t.Fatal(e)
	}
	if _, e = s.RenewKeepalive(ctx, p, execProject, c.MachineID, lease.ID, 60); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("revoked renewal", e)
	}
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	m, e := idleMachine(ctx, tx, execProject, c.MachineID)
	if e != nil {
		t.Fatal(e)
	}
	state, e := idleState(ctx, tx, m)
	if e != nil || len(state.Leases) != 0 {
		t.Fatal("revoked session retains lease", e)
	}
}

func TestIdleLeaseRetentionWindowAndRevokedGenerationCapacity(t *testing.T) {
	s, db, ctx, _, c, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	old, e := s.AcquireKeepalive(ctx, p, execProject, c.MachineID, "old", 30)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE machine_keepalive_leases SET created_at=clock_timestamp()-interval '25 hours',expires_at=clock_timestamp()-interval '24 hours' WHERE id=$1`, old.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AcquireKeepalive(ctx, p, execProject, c.MachineID, "new", 30); e != nil {
		t.Fatal(e)
	}
	var count int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM machine_keepalive_leases WHERE id=$1`, old.ID).Scan(&count); e != nil || count != 0 {
		t.Fatal("old terminal retention", e)
	}
	fresh, e := s.AcquireKeepalive(ctx, p, execProject, c.MachineID, "old", 30)
	if e != nil || fresh.ID == old.ID {
		t.Fatal("post-window new admission", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE machine_keepalive_leases SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, fresh.ID); e != nil {
		t.Fatal(e)
	}
	replay, e := s.AcquireKeepalive(ctx, p, execProject, c.MachineID, "old", 30)
	if e != nil || replay.ID != fresh.ID || replay.ExpiresAt.After(time.Now()) {
		t.Fatal("expired key revived within window", e)
	}
}
func TestIdleBoundedCandidatePageDoesNotStarveAfterRefusal(t *testing.T) {
	s, db, ctx, _, c, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	if _, e := s.SetIdlePolicy(ctx, p, execProject, c.MachineID, IdlePolicy{1, 60, 0}); e != nil {
		t.Fatal(e)
	}
	var first string
	for i := 0; i < 64; i++ {
		tx, e := db.BeginTx(ctx, nil)
		if e != nil {
			t.Fatal(e)
		}
		mid, _ := id()
		if i == 0 {
			first = mid
		}
		op, _ := id()
		assignment, _ := id()
		if _, e := tx.ExecContext(ctx, `INSERT INTO operations SELECT (jsonb_populate_record(NULL::operations,to_jsonb(o)||jsonb_build_object('id',$2::text,'idempotency_key',$2::text))).* FROM operations o WHERE id=$1`, c.OperationID, op); e != nil {
			t.Fatal(e)
		}
		if _, e := tx.ExecContext(ctx, `INSERT INTO machines SELECT (jsonb_populate_record(NULL::machines,to_jsonb(m)||jsonb_build_object('id',$2::text,'operation_id',$3::text,'assignment_id',$4::text,'current_operation_id',$3::text))).* FROM machines m WHERE id=$1`, c.MachineID, mid, op, assignment); e != nil {
			t.Fatal(e)
		}
		if _, e := tx.ExecContext(ctx, `INSERT INTO machine_idle_policies(machine_id,idle_seconds,issuer_id,activity_generation,last_activity_at,updated_at) VALUES($1,60,'viewer',1,clock_timestamp()-interval '90 seconds',clock_timestamp()-interval '1 day')`, mid); e != nil {
			t.Fatal(e)
		}
		if _, e := tx.ExecContext(ctx, `INSERT INTO machine_running_intervals(machine_id,generation,accepted_at) VALUES($1,1,clock_timestamp()-interval '90 seconds')`, mid); e != nil {
			t.Fatal(e)
		}
		if _, e = tx.ExecContext(ctx, `INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256) VALUES($1,$2,$3,$4,1,1,$5)`, op, mid, c.NodeID, assignment, c.NodeGeneration); e != nil {
			t.Fatal(e)
		}
		if e = tx.Commit(); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := db.ExecContext(ctx, `WITH interval_update AS(UPDATE machine_running_intervals SET accepted_at=clock_timestamp()-interval '90 seconds' WHERE machine_id=$1) UPDATE machine_idle_policies SET last_activity_at=clock_timestamp()-interval '90 seconds' WHERE machine_id=$1`, c.MachineID); e != nil {
		t.Fatal(e)
	}
	held, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Rollback()
	if err := idleLock(ctx, held, first); err != nil {
		t.Fatal(err)
	}
	pass, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if e := s.ReconcileIdle(pass); e != nil {
		t.Fatal(e)
	}
	if e := s.ReconcileIdle(pass); e != nil {
		t.Fatal(e)
	}
	state, e := s.GetIdlePolicy(ctx, p, execProject, c.MachineID)
	if e != nil || state.SuspensionReason != "idle" {
		t.Fatal("blocked page starved eligible machine", state, e)
	}
}

func idleSuspendedFixture(t *testing.T) (*Store, *sql.DB, context.Context, auth.Principal, Command, CheckpointOperation) {
	t.Helper()
	s, db, ctx, cert, c, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	if _, e := s.SetIdlePolicy(ctx, p, execProject, c.MachineID, IdlePolicy{1, 60, 0}); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `WITH interval_update AS(UPDATE machine_running_intervals SET accepted_at=clock_timestamp()-interval '90 seconds' WHERE machine_id=$1) UPDATE machine_idle_policies SET last_activity_at=clock_timestamp()-interval '90 seconds' WHERE machine_id=$1`, c.MachineID); e != nil {
		t.Fatal(e)
	}
	if e := s.reconcileIdleMachine(ctx, execProject, c.MachineID); e != nil {
		t.Fatal(e)
	}
	r, e := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE machine_id=$1`, c.MachineID))
	if e != nil {
		t.Fatal(e)
	}
	h := strings.Repeat("e", 64)
	compat := checkpoint.Compatibility{Architecture: "amd64", HostID: "lab", HostBootID: "01234567-89ab-cdef-0123-456789abcdee", HostKernel: "6.8", CPUFingerprintSHA256: h, MicrocodeFingerprintSHA256: h, FirecrackerVersion: "1.16.0", JailerVersion: "1.16.0", DeviceLayoutSHA256: h}
	d := hostruntime.CheckpointDiscoveryResult{Version: 1, Discovery: r.Discovery, RequestSHA256: r.Discovery.SHA256(), Compatibility: compat, ProfileSHA256: r.Discovery.Source.ProfileSHA256, GuestBootID: r.Discovery.Source.GuestBootID, ObservedAt: r.Discovery.IssuedAt}
	r, _, e = s.CompleteCheckpointDiscovery(ctx, cert, d)
	if e != nil {
		t.Fatal(e)
	}
	sc := *r.SuspendCommand
	manifest := checkpoint.Manifest{Version: 1, Kind: "execution", Durability: "local-only", SnapshotType: "full", CheckpointID: r.ID, Source: sc.ManifestSource(), Compatibility: compat, Resources: sc.Resources, CreatedAt: sc.IssuedAt, Artifacts: checkpoint.Artifacts{Root: checkpoint.Artifact{Bytes: 64 << 20, SHA256: h}, Data: checkpoint.Artifact{Bytes: 64 << 20, SHA256: h}, Memory: checkpoint.Artifact{Bytes: sc.Resources.MemoryMiB << 20, SHA256: h}, State: checkpoint.Artifact{Bytes: 4096, SHA256: h}}}
	result := hostruntime.SuspendResult{Version: 1, Command: sc, Manifest: manifest, SourceExit: checkpoint.ExitProof{Runtime: checkpoint.RuntimeIdentity{OperationID: c.OperationID, CommandSHA256: c.SHA256(), HostBootID: compat.HostBootID, PID: 100, StartTicks: 1, CgroupDevice: 1, CgroupInode: 1}, ReceiptSHA256: h, ExitedAt: sc.IssuedAt}, CompletedAt: sc.IssuedAt}
	if _, _, e = s.CompleteSuspend(ctx, cert, result); e != nil {
		t.Fatal(e)
	}
	return s, db, ctx, p, c, r
}

func TestIdleWakeCoalescesAndCapacityRefusalRetainsCheckpoint(t *testing.T) {
	s, db, ctx, p, c, r := idleSuspendedFixture(t)
	if _, e := db.ExecContext(ctx, `UPDATE node_capacities SET maintenance=true WHERE node_id=$1`, c.NodeID); e != nil {
		t.Fatal(e)
	}
	denied, e := s.Wake(ctx, p, execProject, c.MachineID)
	if e != nil || denied.Status != "capacity_unavailable" {
		t.Fatal(denied, e)
	}
	var held bool
	if e = db.QueryRowContext(ctx, `SELECT released_at IS NULL FROM machine_checkpoint_reservations WHERE checkpoint_id=$1`, r.ID).Scan(&held); e != nil || !held {
		t.Fatal("capacity refusal released storage", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE node_capacities SET maintenance=false WHERE node_id=$1`, c.NodeID); e != nil {
		t.Fatal(e)
	}
	type answer struct {
		r WakeResult
		e error
	}
	answers := make(chan answer, 8)
	gate := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func() { <-gate; r, e := s.Wake(ctx, p, execProject, c.MachineID); answers <- answer{r, e} }()
	}
	close(gate)
	var op string
	for i := 0; i < 8; i++ {
		a := <-answers
		if a.e != nil || a.r.Status != "resuming" || a.r.Checkpoint == nil {
			t.Fatal(a.r, a.e)
		}
		got := a.r.Checkpoint.ResumeCommand.OperationID
		if op == "" {
			op = got
		}
		if got != op {
			t.Fatal("multiple wake operations")
		}
	}
	var count int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM operations WHERE project_id=$1 AND action='machine.resume'`, execProject).Scan(&count); e != nil || count != 1 {
		t.Fatal("duplicate resume", count, e)
	}
}
func TestIdleTerminalInputDeduplicatesReplay(t *testing.T) {
	s, db, ctx, _, c, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	if _, e := s.SetIdlePolicy(ctx, p, execProject, c.MachineID, IdlePolicy{1, 60, 0}); e != nil {
		t.Fatal(e)
	}
	terminal, _, e := s.CreateTerminal(ctx, p, execProject, c.MachineID, "activity", terminalTestSpec())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE terminal_sessions SET phase='open',agent_epoch=$2 WHERE id=$1`, terminal.ID, strings.Repeat("a", 32)); e != nil {
		t.Fatal(e)
	}
	if e = s.RecordTerminalInput(ctx, p, execProject, c.MachineID, terminal.ID, c.Generation, 1); e != nil {
		t.Fatal(e)
	}
	before, e := s.GetIdlePolicy(ctx, p, execProject, c.MachineID)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.RecordTerminalInput(ctx, p, execProject, c.MachineID, terminal.ID, c.Generation, 1); e != nil {
		t.Fatal(e)
	}
	after, e := s.GetIdlePolicy(ctx, p, execProject, c.MachineID)
	if e != nil || !before.LastActivityAt.Equal(*after.LastActivityAt) {
		t.Fatal("replayed input extends activity", e)
	}
}

func TestIdleLeaseDoesNotBlockAuthSessionCollection(t *testing.T) {
	s, db, ctx, _, c, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	lease, e := s.AcquireKeepalive(ctx, p, execProject, c.MachineID, "session-gc", 60)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `DELETE FROM auth_sessions WHERE id=$1`, p.SessionID); e != nil {
		t.Fatal("lease blocked session GC", e)
	}
	var count int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM machine_keepalive_leases WHERE id=$1`, lease.ID).Scan(&count); e != nil || count != 0 {
		t.Fatal("orphan session lease", e)
	}
	if _, e = s.RenewKeepalive(ctx, p, execProject, c.MachineID, lease.ID, 60); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("collected session renewed", e)
	}
}

func TestIdleApplicationActivityFencesReplayAndGeneration(t *testing.T) {
	s, db, ctx, _, c, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	if _, e := s.SetIdlePolicy(ctx, p, execProject, c.MachineID, IdlePolicy{1, 60, 0}); e != nil {
		t.Fatal(e)
	}
	if e := s.RecordApplicationActivity(ctx, p, execProject, c.MachineID, "editor", c.Generation, 2); e != nil {
		t.Fatal(e)
	}
	before, e := s.GetIdlePolicy(ctx, p, execProject, c.MachineID)
	if e != nil {
		t.Fatal(e)
	}
	for _, seq := range []int64{1, 2} {
		if e = s.RecordApplicationActivity(ctx, p, execProject, c.MachineID, "editor", c.Generation, seq); e != nil {
			t.Fatal(e)
		}
	}
	if e = s.RecordApplicationActivity(ctx, p, execProject, c.MachineID, "editor", c.Generation+1, 3); !errors.Is(e, ErrConflict) {
		t.Fatal("stale generation admitted", e)
	}
	after, e := s.GetIdlePolicy(ctx, p, execProject, c.MachineID)
	if e != nil || !before.LastActivityAt.Equal(*after.LastActivityAt) {
		t.Fatal("replay refreshed activity", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE auth_sessions SET revoked_at=clock_timestamp() WHERE id=$1`, p.SessionID); e != nil {
		t.Fatal(e)
	}
	if e = s.RecordApplicationActivity(ctx, p, execProject, c.MachineID, "editor", c.Generation, 3); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("revoked session reported activity", e)
	}
}

func TestIdleLeaseConfirmationRequiresCommit(t *testing.T) {
	s, db, ctx, _, c, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	if _, err := s.SetIdlePolicy(ctx, p, execProject, c.MachineID, IdlePolicy{1, 60, 300}); err != nil {
		t.Fatal(err)
	}
	rollback := unconfirmedRelease(t, ctx, s, false)
	lost := unconfirmedRelease(t, ctx, s, true)
	check := func(lease KeepaliveLease, err error) {
		t.Helper()
		if !errors.Is(err, errReleaseCommit) || lease != (KeepaliveLease{}) {
			t.Errorf("unconfirmed lease returned: id=%v released=%v err=%v", lease.ID != "", lease.ReleasedAt != nil, err)
		}
	}
	active := func(n int) KeepaliveLease {
		t.Helper()
		state, err := s.GetIdlePolicy(ctx, p, execProject, c.MachineID)
		if err != nil || len(state.Leases) != n {
			t.Fatalf("got %d active leases, want %d: %v", len(state.Leases), n, err)
		}
		if n == 0 {
			return KeepaliveLease{}
		}
		return state.Leases[0]
	}
	acquire := func(store *Store) (KeepaliveLease, error) {
		return store.AcquireKeepalive(ctx, p, execProject, c.MachineID, "lost", 60)
	}
	check(acquire(rollback))
	active(0)
	check(acquire(lost))
	original := active(1)
	check(acquire(rollback)) // Replay also needs a successful commit.
	lease, err := acquire(s)
	if err != nil || lease.ID != original.ID || !lease.ExpiresAt.Equal(original.ExpiresAt) {
		t.Fatal("retry changed lease", err)
	}
	if bad, err := s.AcquireKeepalive(ctx, p, execProject, c.MachineID, "lost", 90); !errors.Is(err, ErrConflict) || bad != (KeepaliveLease{}) {
		t.Error("conflicting retry returned the existing lease", err)
	}

	check(rollback.RenewKeepalive(ctx, p, execProject, c.MachineID, lease.ID, 180))
	if !active(1).ExpiresAt.Equal(original.ExpiresAt) {
		t.Fatal("rollback extended lease")
	}
	check(lost.RenewKeepalive(ctx, p, execProject, c.MachineID, lease.ID, 180))
	renewed := active(1)
	if renewed.ID != lease.ID || !renewed.ExpiresAt.After(original.ExpiresAt) {
		t.Fatal("missing committed renewal")
	}
	check(rollback.ReleaseKeepalive(ctx, p, execProject, c.MachineID, lease.ID))
	if !active(1).ExpiresAt.Equal(renewed.ExpiresAt) {
		t.Fatal("rolled-back release changed lease")
	}
	check(lost.ReleaseKeepalive(ctx, p, execProject, c.MachineID, lease.ID))
	active(0)
	released, err := s.ReleaseKeepalive(ctx, p, execProject, c.MachineID, lease.ID)
	if err != nil || released.ReleasedAt == nil || released.ID != lease.ID {
		t.Fatal("release retry", err)
	}
	replay, err := acquire(s)
	if err != nil || replay.ReleasedAt == nil || !replay.ReleasedAt.Equal(*released.ReleasedAt) {
		t.Fatal("release timestamp changed", err)
	}
	if _, err := s.RenewKeepalive(ctx, p, execProject, c.MachineID, lease.ID, 90); !errors.Is(err, ErrConflict) {
		t.Fatal("renewed released lease", err)
	}
	active(0)
}

func TestIdleLeaseVisibleBeforePolicyOptIn(t *testing.T) {
	s, db, ctx, _, c, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	lost := unconfirmedRelease(t, ctx, s, true)
	if got, err := lost.AcquireKeepalive(ctx, p, execProject, c.MachineID, "before-policy", 60); !errors.Is(err, errReleaseCommit) || got != (KeepaliveLease{}) {
		t.Fatal("expected an unconfirmed lease", err)
	}
	state, err := s.GetIdlePolicy(ctx, p, execProject, c.MachineID)
	if err != nil || len(state.Leases) != 1 || state.Policy != (IdlePolicy{Version: 1}) || state.IdleDeadline != nil || state.MaxRuntimeDeadline != nil || state.LastActivityAt != nil {
		t.Fatalf("lease missing or policy changed: %+v %v", state, err)
	}
	lease, err := s.AcquireKeepalive(ctx, p, execProject, c.MachineID, "before-policy", 60)
	if err != nil || lease.ID != state.Leases[0].ID || !lease.ExpiresAt.Equal(state.Leases[0].ExpiresAt) {
		t.Fatal("visible lease differs from retry", err)
	}
	if _, err := s.ReleaseKeepalive(ctx, p, execProject, c.MachineID, lease.ID); err != nil {
		t.Fatal(err)
	}
	state, err = s.GetIdlePolicy(ctx, p, execProject, c.MachineID)
	if err != nil || len(state.Leases) != 0 {
		t.Fatal("released lease still visible", err)
	}
	var configured bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM machine_idle_policies WHERE machine_id=$1)`, c.MachineID).Scan(&configured); err != nil || configured {
		t.Fatal("lease implicitly enabled an idle policy", err)
	}
}
