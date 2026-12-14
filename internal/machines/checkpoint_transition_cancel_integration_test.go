//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// cancelFixture is terminalTransitionFixture with the pre-admission rows
// captured: an admitted transition (I.4) whose launch (I.5) never ran.
type cancelFixture struct {
	s      *Store
	db     *sql.DB
	ctx    context.Context
	cert   *x509.Certificate
	r      TransitionOperation
	before map[string]string
	usage  [2]Quota
	ev     hostruntime.CheckpointTransitionEvidence
	policy string
	art    string
}

// cancelRows are the rows admission changes and a cancellation restores.
// Revision counters advance and are compared separately.
func cancelRows(t *testing.T, ctx context.Context, db *sql.DB, machine, checkpoint string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for name, q := range map[string]string{
		"machine":     `SELECT (to_jsonb(m)-'desired_revision'-'observed_revision')::text FROM machines m WHERE id=$1`,
		"reservation": `SELECT to_jsonb(h)::text FROM machine_reservations h WHERE machine_id=$1`,
		"checkpoint":  `SELECT to_jsonb(c)::text FROM machine_checkpoints c WHERE id=$2`,
	} {
		var raw string
		if e := db.QueryRowContext(ctx, q+` AND $1::text IS NOT NULL AND $2::text IS NOT NULL`, machine, checkpoint).Scan(&raw); e != nil {
			t.Fatal(name, e)
		}
		out[name] = raw
	}
	return out
}

func cancelUsage(t *testing.T, ctx context.Context, db *sql.DB, project, node string) [2]Quota {
	t.Helper()
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	p, e := usage(ctx, tx, "project_id", project)
	if e != nil {
		t.Fatal(e)
	}
	n, e := usage(ctx, tx, "node_id", node)
	if e != nil {
		t.Fatal(e)
	}
	return [2]Quota{p, n}
}

func newCancelFixture(t *testing.T) cancelFixture {
	t.Helper()
	s, db, ctx, cert, old, p, ev, artifact := transitionPreparationFixture(t)
	if err := s.ApproveCheckpointTransitionPolicy(ctx, "admin", "lab", "policy", p); err != nil {
		t.Fatal("transition policy", err)
	}
	prep, _, err := s.PrepareCheckpointTransition(ctx, "admin", execProject, old.MachineID, "prep", p.PolicyID, artifact, ev)
	if err != nil {
		t.Fatal("transition preparation", err)
	}
	if _, err = s.AcceptCheckpointTransitionPreparation(ctx, cert, prep.ID, ev.SHA256()); err != nil {
		t.Fatal("transition preparation acceptance", err)
	}
	if _, err = db.ExecContext(ctx, `UPDATE nodes SET capabilities=jsonb_build_object('runtime_profiles_generation_sha256',$1::text,'runtime_profiles',jsonb_build_array($2::text)) WHERE id=$3`, ev.TargetNodeGenerationSHA256, old.Template.EffectiveRuntimeProfile().SHA256(), old.NodeID); err != nil {
		t.Fatal("transition capabilities", err)
	}
	f := cancelFixture{s: s, db: db, ctx: ctx, cert: cert, ev: ev, policy: p.PolicyID, art: artifact}
	f.before = cancelRows(t, ctx, db, old.MachineID, ev.CheckpointID)
	f.usage = cancelUsage(t, ctx, db, execProject, old.NodeID)
	f.r, _, err = admitTransitionTest(ctx, s, db, old.MachineID, "admit", prep.ID)
	if err != nil {
		t.Fatal("transition admission", err)
	}
	return f
}

func (f cancelFixture) request() TransitionCancelRequest {
	return TransitionCancelRequest{CheckpointID: f.r.CheckpointID, CommandSHA256: f.r.Command.SHA256(), AcknowledgeClosedUnrun: true}
}

func (f cancelFixture) cancel(key string, in TransitionCancelRequest) (TransitionCancelOperation, bool, error) {
	return f.s.CancelCheckpointTransition(f.ctx, "admin", execProject, f.r.Command.MachineID, key, in)
}

// execution is real launch-preparation evidence for authorizeTransitionResume.
func (f cancelFixture) execution(t *testing.T) hostruntime.TransitionResumeExecution {
	t.Helper()
	q, _, err := f.s.prepareTransitionResume(f.ctx, f.cert, f.r.CheckpointID, f.r.Command.SHA256())
	if err != nil {
		t.Fatal("launch preparation", err)
	}
	c := f.r.Command
	ev := c.CheckpointTransition.Evidence
	p := hostruntime.TransitionResumePreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("2", 32), SourceProvenanceSHA256: ev.Source.ProvenanceSHA256, TargetProvenanceSHA256: ev.Target.ProvenanceSHA256, CurrentRootSHA256: transitionTestHash(ev.Target.Root), CurrentLaneSHA256: c.NodeGeneration, PayloadInventorySHA256: strings.Repeat("3", 64), PreparedAt: q.IssuedAt, ExpiresAt: q.ExpiresAt}
	return hostruntime.TransitionResumeExecution{Version: 1, Request: q, Preparation: p}
}

// foreignSession is a backend of another test process sharing the database:
// the plain DSN (no fixture schema or application_name), opened before the
// fixture so that its pid is below every fixture backend.
func foreignSession(t *testing.T) (*sql.Conn, int) {
	t.Helper()
	dsn := os.Getenv("SHAPEBOX_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("disposable PostgreSQL required")
	}
	db, e := sql.Open("pgx", dsn)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { db.Close() })
	c, e := db.Conn(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.Close() })
	var pid int
	if e = c.QueryRowContext(context.Background(), `SELECT pg_backend_pid()`).Scan(&pid); e != nil {
		t.Fatal(e)
	}
	return c, pid
}

func wantTransitionReason(t *testing.T, what string, err error, reason string) {
	t.Helper()
	var r *TransitionRefusal
	if !errors.As(err, &r) || r.Reason != reason {
		t.Fatalf("%s: want typed refusal %s, got %v", what, reason, err)
	}
}

func (f cancelFixture) count(t *testing.T, q string, args ...any) int {
	t.Helper()
	var n int
	if e := f.db.QueryRowContext(f.ctx, q, args...).Scan(&n); e != nil {
		t.Fatal(q, e)
	}
	return n
}

// TestTransitionCancelRestoresPreAdmissionState is the accepted G18 path: an
// admission with zero grant rows (a launch preparation was issued, which
// confers no durable host state) is canceled; the machine, its reservation
// and the checkpoint are byte-for-byte the pre-admission rows, the target-copy
// debt is released, and nothing can prepare, authorize, look up, receive or
// recover the canceled command afterwards. The checkpoint can be admitted
// again, with the same machine generation.
func TestTransitionCancelRestoresPreAdmissionState(t *testing.T) {
	testTransitionCancelRestoresPreAdmissionState(t, false)
}

func TestTransitionCancelCommitFailure(t *testing.T) {
	testTransitionCancelRestoresPreAdmissionState(t, true)
}

func testTransitionCancelRestoresPreAdmissionState(t *testing.T, inject bool) {
	f := newCancelFixture(t)
	c := f.r.Command
	machine, op := c.MachineID, c.OperationID
	f.execution(t) // preparation_request is set; no grant row
	var revisions [2]int64
	if e := f.db.QueryRowContext(f.ctx, `SELECT desired_revision,observed_revision FROM machines WHERE id=$1`, machine).Scan(&revisions[0], &revisions[1]); e != nil {
		t.Fatal(e)
	}
	out := checkpointCommitStatus(t, f.ctx, f.s, inject, op, "canceled", func(store *Store) (TransitionCancelOperation, bool, error) {
		return store.CancelCheckpointTransition(f.ctx, "admin", execProject, machine, "cancel", f.request())
	})
	if out.Outcome != TransitionCancelOutcome || out.Acknowledgement != "closed_unrun" || out.ResumeOperationID != op || out.CommandSHA256 != c.SHA256() || out.RestoredOperationID != c.PreviousOperationID || out.RestoredState != "resume_retryable" || !out.PreparationIssued || out.ReleasedCopyDiskMiB != c.Template.MemoryMiB+c.Template.DiskMiB+64 {
		t.Fatalf("record %+v", out)
	}
	after := cancelRows(t, f.ctx, f.db, machine, f.r.CheckpointID)
	for name, raw := range f.before {
		if after[name] != raw {
			t.Fatalf("%s not restored:\nbefore %s\nafter  %s", name, raw, after[name])
		}
	}
	var now [2]int64
	if e := f.db.QueryRowContext(f.ctx, `SELECT desired_revision,observed_revision FROM machines WHERE id=$1`, machine).Scan(&now[0], &now[1]); e != nil {
		t.Fatal(e)
	}
	if now[0] != revisions[0]+1 || now[1] != revisions[1]+1 {
		t.Fatal("revision counters must advance", revisions, now)
	}
	if u := cancelUsage(t, f.ctx, f.db, execProject, c.NodeID); u != f.usage {
		t.Fatal("usage not restored", f.usage, u)
	}
	var held int64
	if e := f.db.QueryRowContext(f.ctx, `SELECT COALESCE(sum(additional_disk_mib),0) FROM checkpoint_resume_attempts a WHERE machine_id=$1 AND NOT EXISTS(SELECT 1 FROM checkpoint_resume_copy_releases x WHERE x.resume_operation_id=a.operation_id)`, machine).Scan(&held); e != nil || held != 0 {
		t.Fatal("copy debt retained", held, e)
	}
	if n := f.count(t, `SELECT count(*) FROM operations WHERE (id=$1 AND status='canceled') OR (id=$2 AND status='succeeded' AND action='machine.checkpoint-transition-cancel')`, op, out.OperationID); n != 2 {
		t.Fatal("operations not closed", n)
	}
	if n := f.count(t, `SELECT count(*) FROM machine_incarnations WHERE operation_id=$1 AND transition_canceled_at IS NOT NULL`, op); n != 1 {
		t.Fatal("incarnation not marked", n)
	}
	// Idempotent replay, and a changed body under the same key.
	again, replay, err := f.cancel("cancel", f.request())
	if err != nil || !replay || again != out {
		t.Fatal("replay", err, replay)
	}
	changed := f.request()
	changed.CommandSHA256 = strings.Repeat("0", 64)
	if _, _, err = f.cancel("cancel", changed); !errors.Is(err, ErrConflict) {
		t.Fatal("changed replay", err)
	}
	// A second cancellation under another key is refused (no longer admitted).
	if _, _, err = f.cancel("cancel-2", f.request()); err == nil {
		t.Fatal("second cancellation")
	}
	wantTransitionReason(t, "second cancellation", err, TransitionCancelNotAdmitted)
	// Every node launch endpoint answers the canceled command with a typed refusal.
	_, err = f.s.SelectCheckpointTransition(f.ctx, f.cert, f.r.CheckpointID, c.SHA256())
	wantTransitionReason(t, "select", err, TransitionCanceled)
	_, _, err = f.s.prepareTransitionResume(f.ctx, f.cert, f.r.CheckpointID, c.SHA256())
	wantTransitionReason(t, "prepare", err, TransitionCanceled)
	var raw []byte
	if e := f.db.QueryRowContext(f.ctx, `SELECT preparation_request FROM checkpoint_transition_attempts WHERE operation_id=$1`, op).Scan(&raw); e != nil {
		t.Fatal(e)
	}
	var q hostruntime.TransitionResumePreparationRequest
	if e := json.Unmarshal(raw, &q); e != nil {
		t.Fatal(e)
	}
	ev := c.CheckpointTransition.Evidence
	execution := hostruntime.TransitionResumeExecution{Version: 1, Request: q, Preparation: hostruntime.TransitionResumePreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("2", 32), SourceProvenanceSHA256: ev.Source.ProvenanceSHA256, TargetProvenanceSHA256: ev.Target.ProvenanceSHA256, CurrentRootSHA256: transitionTestHash(ev.Target.Root), CurrentLaneSHA256: c.NodeGeneration, PayloadInventorySHA256: strings.Repeat("3", 64), PreparedAt: q.IssuedAt, ExpiresAt: q.ExpiresAt}}
	_, err = f.s.authorizeTransitionResume(f.ctx, f.cert, execution)
	wantTransitionReason(t, "authorize", err, TransitionCanceled)
	_, _, err = f.s.LookupCheckpointTransitionAuthorization(f.ctx, f.cert, execution)
	wantTransitionReason(t, "lookup", err, TransitionCanceled)
	if _, _, err = f.s.requestTransitionTerminal(f.ctx, "admin", execProject, machine, "terminal", "never_launched", transitionExpectedOwner(f.r)); err == nil {
		t.Fatal("terminal request after cancellation")
	}
	// 0068 refuses every later authority row in the database itself.
	for name, q := range map[string]string{
		"grant":     `INSERT INTO checkpoint_transition_execution_grants(operation_id,execution_sha256,execution,authorized_at,expires_at) VALUES($1,repeat('a',64),'{}',clock_timestamp(),clock_timestamp()+interval '10 seconds')`,
		"receipt":   `INSERT INTO machine_command_receipts(operation_id,machine_id,assignment_id,node_id,command_sha256) SELECT operation_id,machine_id,assignment_id,node_id,repeat('a',64) FROM machine_incarnations WHERE operation_id=$1`,
		"prepare":   `UPDATE checkpoint_transition_attempts SET preparation_request='{"v":2}' WHERE operation_id=$1`,
		"result":    `UPDATE checkpoint_transition_attempts SET result='{}',completed_at=clock_timestamp() WHERE operation_id=$1`,
		"lifecycle": `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES(repeat('9',32),'` + execProject + `','x','after-cancel',decode(repeat('a',64),'hex'),'{}'); INSERT INTO checkpoint_transition_lifecycle(operation_id,resume_operation_id,kind,issuer_id,command) VALUES(repeat('9',32),$1,'never_launched','admin','{}')`,
		"uncancel":  `UPDATE machine_incarnations SET transition_canceled_at=NULL WHERE operation_id=$1`,
	} {
		tx, e := f.db.BeginTx(f.ctx, nil)
		if e != nil {
			t.Fatal(e)
		}
		if strings.Contains(q, "; ") {
			parts := strings.SplitN(q, "; ", 2)
			if _, e = tx.ExecContext(f.ctx, parts[0]); e == nil {
				_, e = tx.ExecContext(f.ctx, parts[1], op)
			}
		} else {
			_, e = tx.ExecContext(f.ctx, q, op)
		}
		tx.Rollback()
		if e == nil || !strings.Contains(e.Error(), "cancel") {
			t.Fatalf("%s after cancellation: %v", name, e)
		}
	}
	// The relaxed generation uniqueness holds only because an incarnation is
	// marked canceled solely by its own recorded cancellation, once, with
	// nothing else changed, and never inserted canceled: otherwise a live
	// incarnation could give up its generation to a second live one.
	for name, steps := range map[string][]string{
		"live incarnation without a cancellation": {`UPDATE machine_incarnations SET transition_canceled_at=clock_timestamp() WHERE operation_id='` + c.PreviousOperationID + `'`},
		"inserted canceled": {
			`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES(repeat('7',32),'` + execProject + `','x','inserted-canceled',decode(repeat('a',64),'hex'),'{}')`,
			`INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256,transition_canceled_at) VALUES(repeat('7',32),'` + machine + `','` + c.NodeID + `',repeat('7',32),999,1,'` + c.NodeGeneration + `',clock_timestamp())`,
		},
		"marked with another column changed": {
			`ALTER TABLE machine_incarnations DISABLE TRIGGER machine_incarnation_transition_canceled`,
			`UPDATE machine_incarnations SET transition_canceled_at=NULL WHERE operation_id='` + op + `'`,
			`ALTER TABLE machine_incarnations ENABLE TRIGGER machine_incarnation_transition_canceled`,
			`UPDATE machine_incarnations SET transition_canceled_at=clock_timestamp(),generation=generation+5 WHERE operation_id='` + op + `'`,
		},
	} {
		tx, e := f.db.BeginTx(f.ctx, nil)
		if e != nil {
			t.Fatal(e)
		}
		for _, q := range steps {
			if _, e = tx.ExecContext(f.ctx, q); e != nil {
				break
			}
		}
		tx.Rollback()
		if e == nil || !strings.Contains(e.Error(), "incarnation cancellation requires its recorded transition cancellation") && !strings.Contains(e.Error(), "incarnation inserted canceled") {
			t.Fatalf("incarnation guard, %s: %v", name, e)
		}
	}
	// The checkpoint is resume_retryable again: a fresh preparation and
	// admission succeed with the canceled attempt's generation.
	prep, _, err := f.s.PrepareCheckpointTransition(f.ctx, "admin", execProject, machine, "prep-2", f.policy, f.art, f.ev)
	if err != nil {
		t.Fatal("preparation after cancellation", err)
	}
	if _, err = f.s.AcceptCheckpointTransitionPreparation(f.ctx, f.cert, prep.ID, f.ev.SHA256()); err != nil {
		t.Fatal(err)
	}
	next, _, err := admitTransitionTest(f.ctx, f.s, f.db, machine, "admit-2", prep.ID)
	if err != nil {
		t.Fatal("admission after cancellation", err)
	}
	if next.Command.Generation != c.Generation || next.Command.OperationID == op || next.Command.PreviousOperationID != c.PreviousOperationID {
		t.Fatal("re-admission identity", next.Command.Generation, c.Generation)
	}
	if _, err = f.s.SelectCheckpointTransition(f.ctx, f.cert, f.r.CheckpointID, next.Command.SHA256()); err != nil {
		t.Fatal("select re-admitted command", err)
	}
	_, err = f.s.SelectCheckpointTransition(f.ctx, f.cert, f.r.CheckpointID, c.SHA256())
	wantTransitionReason(t, "select canceled after re-admission", err, TransitionCanceled)
	// The replay still answers the historical cancellation.
	if again, replay, err = f.cancel("cancel", f.request()); err != nil || !replay || again != out {
		t.Fatal("replay after re-admission", err)
	}
}

// TestTransitionCancelRefusals: every refusal is typed and changes nothing.
func TestTransitionCancelRefusals(t *testing.T) {
	unchanged := func(t *testing.T, f cancelFixture) {
		t.Helper()
		if n := f.count(t, `SELECT count(*) FROM checkpoint_transition_cancellations`); n != 0 {
			t.Fatal("refusal wrote a cancellation", n)
		}
		if n := f.count(t, `SELECT count(*) FROM machine_checkpoints WHERE id=$1 AND state<>'resume_retryable'`, f.r.CheckpointID); n != 1 {
			t.Fatal("refusal changed the checkpoint")
		}
		if n := f.count(t, `SELECT count(*) FROM operations WHERE action='machine.checkpoint-transition-cancel'`); n != 0 {
			t.Fatal("refusal wrote an operation", n)
		}
	}
	t.Run("acknowledgement", func(t *testing.T) {
		f := newCancelFixture(t)
		in := f.request()
		in.AcknowledgeClosedUnrun = false
		_, _, err := f.cancel("cancel", in)
		wantTransitionReason(t, "no acknowledgement", err, TransitionCancelAcknowledgementRequired)
		if !errors.Is(err, ErrInvalid) {
			t.Fatal("acknowledgement class", err)
		}
		unchanged(t, f)
	})
	t.Run("authorization", func(t *testing.T) {
		f := newCancelFixture(t)
		if _, _, err := f.s.CancelCheckpointTransition(f.ctx, "operator", execProject, f.r.Command.MachineID, "cancel", f.request()); !errors.Is(err, ErrUnauthorized) {
			t.Fatal("non-admin", err)
		}
		in := f.request()
		in.CheckpointID = strings.Repeat("f", 32)
		if _, _, err := f.cancel("cancel", in); !errors.Is(err, ErrUnauthorized) {
			t.Fatal("unknown checkpoint", err)
		}
		unchanged(t, f)
	})
	t.Run("selection-changed", func(t *testing.T) {
		f := newCancelFixture(t)
		in := f.request()
		in.CommandSHA256 = strings.Repeat("0", 64)
		_, _, err := f.cancel("cancel", in)
		wantTransitionReason(t, "hash", err, TransitionCancelSelectionChanged)
		unchanged(t, f)
	})
	t.Run("grant-issued", func(t *testing.T) {
		f := newCancelFixture(t)
		if _, err := f.s.authorizeTransitionResume(f.ctx, f.cert, f.execution(t)); err != nil {
			t.Fatal(err)
		}
		_, _, err := f.cancel("cancel", f.request())
		wantTransitionReason(t, "grant", err, TransitionCancelLaunchAuthorized)
		unchanged(t, f)
	})
	t.Run("grant-expired", func(t *testing.T) {
		// An issued, expired grant is the no-delivery path (delivery uncertain),
		// never a cancellation.
		f := newCancelFixture(t)
		if _, err := f.db.ExecContext(f.ctx, `INSERT INTO checkpoint_transition_execution_grants(operation_id,execution_sha256,execution,authorized_at,expires_at) VALUES($1,repeat('b',64),'{}',clock_timestamp()-interval '1 minute',clock_timestamp()-interval '50 seconds')`, f.r.Command.OperationID); err != nil {
			t.Fatal(err)
		}
		_, _, err := f.cancel("cancel", f.request())
		wantTransitionReason(t, "expired grant", err, TransitionCancelLaunchAuthorized)
		unchanged(t, f)
	})
	t.Run("command-received", func(t *testing.T) {
		f := newCancelFixture(t)
		c := f.r.Command
		if _, err := f.db.ExecContext(f.ctx, `INSERT INTO machine_command_receipts(operation_id,machine_id,assignment_id,node_id,command_sha256) VALUES($1,$2,$3,$4,$5)`, c.OperationID, c.MachineID, c.AssignmentID, c.NodeID, c.SHA256()); err != nil {
			t.Fatal(err)
		}
		_, _, err := f.cancel("cancel", f.request())
		wantTransitionReason(t, "receipt", err, TransitionCancelCommandReceived)
		unchanged(t, f)
	})
	t.Run("lifecycle-started", func(t *testing.T) {
		// The product path moves the checkpoint to transition_terminal.
		f := newCancelFixture(t)
		if _, _, err := f.s.requestTransitionTerminal(f.ctx, "admin", execProject, f.r.Command.MachineID, "terminal", "never_launched", transitionExpectedOwner(f.r)); err != nil {
			t.Fatal(err)
		}
		_, _, err := f.cancel("cancel", f.request())
		wantTransitionReason(t, "terminal", err, TransitionCancelNotAdmitted)
		if n := f.count(t, `SELECT count(*) FROM checkpoint_transition_cancellations`); n != 0 {
			t.Fatal("cancellation after terminal request")
		}
		// A lifecycle row while still transitioning (not reachable through
		// the product) is refused with its own reason.
		g := newCancelFixture(t)
		if _, err := g.db.ExecContext(g.ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES(repeat('9',32),$1,'x','lifecycle',decode(repeat('a',64),'hex'),'{}')`, execProject); err != nil {
			t.Fatal(err)
		}
		if _, err := g.db.ExecContext(g.ctx, `INSERT INTO checkpoint_transition_lifecycle(operation_id,resume_operation_id,kind,issuer_id,command) VALUES(repeat('9',32),$1,'never_launched','admin','{}')`, g.r.Command.OperationID); err != nil {
			t.Fatal(err)
		}
		_, _, err = g.cancel("cancel", g.request())
		wantTransitionReason(t, "lifecycle row", err, TransitionCancelLifecycleStarted)
		unchanged(t, g)
	})
	t.Run("admission-unrecorded", func(t *testing.T) {
		f := newCancelFixture(t)
		for _, q := range []string{`ALTER TABLE checkpoint_transition_attempts DISABLE TRIGGER checkpoint_transition_attempt_history`, `UPDATE checkpoint_transition_attempts SET admitted_from=NULL WHERE operation_id='` + f.r.Command.OperationID + `'`, `ALTER TABLE checkpoint_transition_attempts ENABLE TRIGGER checkpoint_transition_attempt_history`} {
			if _, err := f.db.ExecContext(f.ctx, q); err != nil {
				t.Fatal(err)
			}
		}
		_, _, err := f.cancel("cancel", f.request())
		wantTransitionReason(t, "unrecorded", err, TransitionCancelAdmissionUnrecorded)
		unchanged(t, f)
		if _, err = f.db.ExecContext(f.ctx, `UPDATE checkpoint_transition_attempts SET admitted_from='{}' WHERE operation_id=$1`, f.r.Command.OperationID); err == nil {
			t.Fatal("admitted_from is mutable")
		}
	})
	t.Run("admission-changed", func(t *testing.T) {
		f := newCancelFixture(t)
		if _, err := f.db.ExecContext(f.ctx, `UPDATE machines SET observed_at=clock_timestamp() WHERE id=$1`, f.r.Command.MachineID); err != nil {
			t.Fatal(err)
		}
		_, _, err := f.cancel("cancel", f.request())
		wantTransitionReason(t, "changed", err, TransitionCancelAdmissionChanged)
		unchanged(t, f)
	})
	t.Run("reboot-fenced", func(t *testing.T) {
		f := newCancelFixture(t)
		c := f.r.Command
		for _, q := range []string{
			`INSERT INTO node_recovery_registrations(id,node_id,issuer_id,registration_sha256,registration,graph,ownership_closure) VALUES(repeat('5',32),'` + c.NodeID + `','admin',repeat('a',64),'{}','{}','{}')`,
			`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES(repeat('6',32),'` + execProject + `','reboot','fence',decode(repeat('a',64),'hex'),'{}')`,
			`INSERT INTO machine_reboot_retirements(operation_id,registration_id,node_id,machine_id,project_id,issuer_id,request_key,fence_epoch,fence_sha256,fence,command) VALUES(repeat('6',32),repeat('5',32),'` + c.NodeID + `','` + c.MachineID + `','` + execProject + `','admin','reboot',1,repeat('a',64),'{}','{}')`,
		} {
			if _, err := f.db.ExecContext(f.ctx, q); err != nil {
				t.Fatal(err)
			}
		}
		_, _, err := f.cancel("cancel", f.request())
		wantTransitionReason(t, "fenced", err, TransitionCancelRebootFenced)
		unchanged(t, f)
		// The cancellation table's own fence trigger refuses the row even when
		// the proof trigger is set aside (0068 classifies the table as
		// carrying its own fence, not the generic one).
		tx, err := f.db.BeginTx(f.ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		for _, q := range []string{
			`ALTER TABLE checkpoint_transition_cancellations DISABLE TRIGGER checkpoint_transition_cancellation_proof`,
			`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES(repeat('8',32),'` + execProject + `','x','fenced-cancel',decode(repeat('a',64),'hex'),'{}')`,
			`INSERT INTO checkpoint_transition_cancellations(operation_id,resume_operation_id,checkpoint_id,issuer_id,command_sha256,acknowledgement,record) VALUES(repeat('8',32),'` + c.OperationID + `','` + f.r.CheckpointID + `','admin',repeat('a',64),'closed_unrun','{}')`,
		} {
			if _, err = tx.ExecContext(f.ctx, q); err != nil {
				break
			}
		}
		if err == nil || !strings.Contains(err.Error(), "machine reboot recovery fenced") {
			t.Fatal("fenced cancellation row", err)
		}
	})
	t.Run("database-proof", func(t *testing.T) {
		// The insert trigger refuses a cancellation row that skips the restore
		// or names an attempt with a grant, independently of the Go checks.
		f := newCancelFixture(t)
		op := f.r.Command.OperationID
		insert := `INSERT INTO checkpoint_transition_cancellations(operation_id,resume_operation_id,checkpoint_id,issuer_id,command_sha256,acknowledgement,record) VALUES(repeat('8',32),$1,$2,'admin',repeat('a',64),'closed_unrun','{}')`
		if _, err := f.db.ExecContext(f.ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES(repeat('8',32),$1,'x','proof',decode(repeat('a',64),'hex'),'{}')`, execProject); err != nil {
			t.Fatal(err)
		}
		if _, err := f.db.ExecContext(f.ctx, insert, op, f.r.CheckpointID); err == nil || !strings.Contains(err.Error(), "restore the admission first") {
			t.Fatal("unrestored cancellation", err)
		}
		if _, err := f.db.ExecContext(f.ctx, `INSERT INTO checkpoint_transition_execution_grants(operation_id,execution_sha256,execution,authorized_at,expires_at) VALUES($1,repeat('b',64),'{}',clock_timestamp(),clock_timestamp()+interval '10 seconds')`, op); err != nil {
			t.Fatal(err)
		}
		if _, err := f.db.ExecContext(f.ctx, insert, op, f.r.CheckpointID); err == nil || !strings.Contains(err.Error(), "launch authority was issued") {
			t.Fatal("cancellation with a grant row", err)
		}
	})
}

// TestTransitionCancelSerializesWithGrantIssuance is the two-connection race
// of the cancellation against the real launch grant (authorizeTransitionResume),
// in both orders, in the style of TestRebootFenceSerializesWithCheckpointGrantPrologue
// (#459): a third connection holds the machine row so each contender is seen
// parked on the other's lock before it is released. Both sides take the node
// row first; the cancellation's grant count is a later statement.
//
//   - cancel first: the cancellation holds the node row; the grant waits on
//     it, then finds the attempt canceled (typed refusal) and writes no row.
//   - grant first: the grant holds the node row; the cancellation waits on it,
//     then counts the committed grant row and refuses (typed), changing nothing.
//
// A grant count folded into the node-locking statement reads the pre-grant
// snapshot and fails the grant-first case (0068's trigger would then refuse
// untyped instead).
//
// The lock-wait observer sees only this fixture's backends. In cancel first,
// a foreign session (another test process on the same database) queues on
// the cancellation's advisory lock, which is database-wide, with a lower pid
// than every fixture backend; it must not be taken for the grant.
func TestTransitionCancelSerializesWithGrantIssuance(t *testing.T) {
	for _, cancelFirst := range []bool{true, false} {
		name := "grant-first"
		if cancelFirst {
			name = "cancel-first"
		}
		t.Run(name, func(t *testing.T) {
			var foreign *sql.Conn
			var foreignPID int
			if cancelFirst {
				foreign, foreignPID = foreignSession(t)
			}
			f := newCancelFixture(t)
			ctx, machine := f.ctx, f.r.Command.MachineID
			execution := f.execution(t)
			conn := func() (*sql.Conn, int) {
				t.Helper()
				c, e := f.db.Conn(ctx)
				if e != nil {
					t.Fatal(e)
				}
				t.Cleanup(func() { c.Close() })
				var pid int
				if e = c.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); e != nil {
					t.Fatal(e)
				}
				return c, pid
			}
			grant := make(chan error, 1)
			cancel := make(chan error, 1)
			waitBlocked := func(blocker, pid int) (int, string) {
				t.Helper()
				deadline := time.Now().Add(15 * time.Second)
				for {
					var waiter int
					var query string
					e := f.db.QueryRowContext(ctx, `SELECT pid,query FROM pg_stat_activity WHERE wait_event_type='Lock' AND $1=ANY(pg_blocking_pids(pid)) AND ($2=0 OR pid=$2) AND application_name=current_setting('application_name') ORDER BY pid LIMIT 1`, blocker, pid).Scan(&waiter, &query)
					if e == nil {
						return waiter, query
					}
					if !errors.Is(e, sql.ErrNoRows) {
						t.Fatal(e)
					}
					if time.Now().After(deadline) {
						t.Fatal("contender never parked on the other's lock", blocker, pid)
					}
					time.Sleep(5 * time.Millisecond)
				}
			}
			holder, holderPID := conn()
			hold, e := holder.BeginTx(ctx, nil)
			if e != nil {
				t.Fatal(e)
			}
			defer hold.Rollback()
			if _, e = hold.ExecContext(ctx, `SELECT id FROM machines WHERE id=$1 FOR UPDATE`, machine); e != nil {
				t.Fatal(e)
			}
			// The contenders are the real store calls on pooled connections; each
			// is identified as the backend parked on the other's lock.
			runGrant := func() {
				_, err := f.s.authorizeTransitionResume(context.Background(), f.cert, execution)
				grant <- err
			}
			runCancel := func() {
				_, _, err := f.s.CancelCheckpointTransition(context.Background(), "admin", execProject, machine, "cancel", f.request())
				cancel <- err
			}
			first, second := runCancel, runGrant
			if !cancelFirst {
				first, second = runGrant, runCancel
			}
			go first()
			firstPID, query := waitBlocked(holderPID, 0)
			if !strings.Contains(query, "FROM machines WHERE id=$1 FOR UPDATE") {
				t.Fatal("first contender parked before its machine lock:", query)
			}
			foreignDone := make(chan error, 1)
			if cancelFirst {
				// The same project and key as runCancel: another process's
				// cancellation queues on this one's advisory lock.
				go func() {
					tx, e := foreign.BeginTx(context.Background(), nil)
					if e == nil {
						_, e = tx.ExecContext(context.Background(), `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "transition-cancel:"+execProject+":cancel")
						tx.Rollback()
					}
					foreignDone <- e
				}()
				deadline := time.Now().Add(15 * time.Second)
				for parked := false; !parked; {
					if e = f.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND wait_event_type='Lock' AND $2=ANY(pg_blocking_pids(pid)))`, foreignPID, firstPID).Scan(&parked); e != nil {
						t.Fatal(e)
					}
					if !parked {
						if time.Now().After(deadline) {
							t.Fatal("foreign session never queued on the cancellation's advisory lock")
						}
						time.Sleep(5 * time.Millisecond)
					}
				}
			}
			go second()
			_, query = waitBlocked(firstPID, 0)
			if !strings.Contains(query, "FROM nodes WHERE id=$1 FOR UPDATE") {
				t.Fatal("second contender serialized on another statement:", query)
			}
			if e = hold.Rollback(); e != nil {
				t.Fatal(e)
			}
			var granted, canceled error
			for range 2 {
				select {
				case granted = <-grant:
				case canceled = <-cancel:
				case <-time.After(30 * time.Second):
					t.Fatal("contenders did not finish")
				}
			}
			if cancelFirst {
				select {
				case e = <-foreignDone:
					if e != nil {
						t.Fatal("foreign session", e)
					}
				case <-time.After(30 * time.Second):
					t.Fatal("foreign session did not finish")
				}
			}
			grants := f.count(t, `SELECT count(*) FROM checkpoint_transition_execution_grants WHERE operation_id=$1`, f.r.Command.OperationID)
			cancellations := f.count(t, `SELECT count(*) FROM checkpoint_transition_cancellations`)
			if cancelFirst {
				if canceled != nil {
					t.Fatal("cancellation that won the node lock refused", canceled)
				}
				wantTransitionReason(t, "grant after cancellation", granted, TransitionCanceled)
				if grants != 0 || cancellations != 1 {
					t.Fatal("never both", grants, cancellations)
				}
			} else {
				if granted != nil {
					t.Fatal("grant that won the node lock refused", granted)
				}
				wantTransitionReason(t, "cancellation after grant", canceled, TransitionCancelLaunchAuthorized)
				if grants != 1 || cancellations != 0 || f.count(t, `SELECT count(*) FROM machine_checkpoints WHERE id=$1 AND state='transitioning'`, f.r.CheckpointID) != 1 {
					t.Fatal("never both", grants, cancellations)
				}
			}
		})
	}
}
