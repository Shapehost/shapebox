//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/hoststack"
)

// hostStackHeartbeat sends the node's next heartbeat with its current
// generation and the given host_stack capability (omitted when empty).
func hostStackHeartbeat(t *testing.T, db *sql.DB, ctx context.Context, cert *x509.Certificate, status string) error {
	t.Helper()
	var seq int64
	var generation string
	if e := db.QueryRowContext(ctx, `SELECT last_sequence,reported_generation FROM nodes WHERE id='node-a'`).Scan(&seq, &generation); e != nil {
		t.Fatal(e)
	}
	caps := map[string]json.RawMessage{"host_generation_sha256": json.RawMessage(`"` + generation + `"`)}
	if status != "" {
		caps["host_stack"] = json.RawMessage(status)
	}
	raw, _ := json.Marshal(caps)
	_, e := enrollment.NewStore(db, nil).Heartbeat(ctx, cert, seq+1, raw)
	return e
}

func expectHostStackRefusal(t *testing.T, e error, reason string) {
	t.Helper()
	var refusal *HostStackRefusal
	if !errors.As(e, &refusal) || refusal.Reason != reason || !errors.Is(e, ErrConflict) {
		t.Fatal("want typed host stack refusal", reason, e)
	}
}

// CKP-22, CP half: while the node reports an unsanctioned host stack, no
// RAM-checkpoint resume is admitted, authorized or probed, the maintenance
// plan names the condition, the held machines and the operator's choices, and
// no checkpoint or machine state changes. A sanctioned (or unreported) stack
// restores the ordinary path.
func TestHostStackGuardRefusesResumeAndShowsInMaintenancePlan(t *testing.T) {
	s, db, ctx, cert, c, template := execStoreFixture(t)
	running := execStoreMachine(t, s, ctx, cert, template, "running")
	collectionResumeAttempt(t, s, ctx, cert, c, "stack-suspend", nil, true)
	h1, h2 := strings.Repeat("1", 64), strings.Repeat("2", 64)
	sanctioned := `{"version":1,"state":"sanctioned","baseline_sha256":"` + h1 + `","current_sha256":"` + h1 + `"}`
	changed := `{"version":1,"state":"changed","baseline_sha256":"` + h1 + `","current_sha256":"` + h2 + `","changed_fields":["cpu","kernel"]}`
	unverified := `{"version":1,"state":"unverified","baseline_sha256":"` + h1 + `"}`

	// The heartbeat refuses a malformed report and keeps the previous one.
	if e := hostStackHeartbeat(t, db, ctx, cert, changed); e != nil {
		t.Fatal(e)
	}
	for _, bad := range []string{`{"version":1,"state":"sanctioned"}`, `{"version":1,"state":"changed","baseline_sha256":"` + h1 + `","current_sha256":"` + h2 + `"}`, `"sanctioned"`, `{"version":1,"state":"unbaselined","extra":true}`} {
		if e := hostStackHeartbeat(t, db, ctx, cert, bad); !errors.Is(e, enrollment.ErrInvalid) {
			t.Fatal("malformed host_stack accepted", bad, e)
		}
	}
	// Exercise direct store callers as well as the HTTP decoder. JSONB
	// would otherwise keep only the final value of each repeated key.
	var seq int64
	if err := db.QueryRowContext(ctx, `SELECT last_sequence FROM nodes WHERE id='node-a'`).Scan(&seq); err != nil {
		t.Fatal(err)
	}
	for _, caps := range []string{
		`{"host_stack":` + changed + `,"host_stack":` + sanctioned + `}`,
		`{"host_stack":` + changed + `,"host_\u0073tack":` + sanctioned + `}`,
		`{"host_stack":{"version":1,"State":"unbaselined"}}`,
		`{"host-stack":` + changed + `}`,
		`{"HOST_STACK":` + changed + `,"host_stack":` + sanctioned + `}`,
	} {
		if _, err := enrollment.NewStore(db, nil).Heartbeat(ctx, cert, seq+1, json.RawMessage(caps)); !errors.Is(err, enrollment.ErrInvalid) {
			t.Fatal("ambiguous capability accepted", err)
		}
	}
	var after int64
	if err := db.QueryRowContext(ctx, `SELECT last_sequence FROM nodes WHERE id='node-a'`).Scan(&after); err != nil || after != seq {
		t.Fatal("invalid report advanced heartbeat sequence", err)
	}
	var stored string
	if e := db.QueryRowContext(ctx, `SELECT capabilities->'host_stack'->>'state' FROM nodes WHERE id='node-a'`).Scan(&stored); e != nil || stored != "changed" {
		t.Fatal("refused heartbeat replaced the report", stored, e)
	}

	unchanged := func(step string) {
		t.Helper()
		var cp, observed string
		var ops int
		if e := db.QueryRowContext(ctx, `SELECT k.state,m.observed_state,(SELECT count(*) FROM operations WHERE action='machine.resume') FROM machine_checkpoints k JOIN machines m ON m.id=k.machine_id WHERE k.machine_id=$1 AND k.state NOT IN ('retired','aborted')`, c.MachineID).Scan(&cp, &observed, &ops); e != nil || cp != "suspended" || observed != "suspended" || ops != 0 {
			t.Fatal(step, "refusal changed state", cp, observed, ops, e)
		}
	}
	_, _, e := s.Resume(ctx, "operator", execProject, c.MachineID, "resume-changed")
	expectHostStackRefusal(t, e, hoststack.ReasonChanged)
	unchanged("changed")
	// A transition resume restores a RAM checkpoint too.
	_, _, e = s.AdmitCheckpointTransition(ctx, "operator", execProject, c.MachineID, "transition-changed", strings.Repeat("a", 32))
	expectHostStackRefusal(t, e, hoststack.ReasonChanged)
	unchanged("transition")

	p, e := s.NodeMaintenancePlan(ctx, "admin", "node-a")
	if e != nil {
		t.Fatal(e)
	}
	h := p.HostStack
	if h == nil || h.State != "changed" || h.BaselineSHA256 != h1 || h.CurrentSHA256 != h2 || !slices.Equal(h.ChangedFields, []string{"cpu", "kernel"}) || h.ResumeRefusal != hoststack.ReasonChanged {
		t.Fatal("plan host stack", h)
	}
	if !slices.Equal(h.AffectedMachines, []string{c.MachineID}) || !slices.Equal(h.Choices, []string{HostStackChoiceRestore, HostStackChoiceDrain, HostStackChoiceDisarm, HostStackChoiceColdRestart, HostStackChoiceRequalify}) {
		t.Fatal("plan host stack machines and choices", h)
	}
	sm := planMachine(t, p, c.MachineID)
	if sm.Checkpoint == nil || sm.Checkpoint.Stranded || !slices.Equal(sm.Refusals, []string{RefuseRAMCheckpointRelocation, hoststack.ReasonChanged}) || !slices.Equal(sm.Choices, []string{ChoiceExplicitRecovery, ChoiceDelete, ChoiceWait}) {
		t.Fatal("held machine", sm)
	}
	// A running machine keeps running; it may be stopped but not suspended,
	// since a new RAM checkpoint on this stack would be held too.
	if rm := planMachine(t, p, running.MachineID); !slices.Equal(rm.Choices, []string{ChoiceStop, ChoiceWait}) || len(rm.Refusals) != 0 {
		t.Fatal("running machine choices", rm)
	}
	suspendRefused := func(step, reason string) {
		t.Helper()
		_, _, e := s.Suspend(ctx, "operator", execProject, running.MachineID, "suspend-"+step)
		expectHostStackRefusal(t, e, reason)
		var checkpoints, ops int
		var desired, observed string
		if e = db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM machine_checkpoints WHERE machine_id=$1),(SELECT count(*) FROM operations WHERE action='machine.suspend' AND idempotency_key=$2),m.desired_state,m.observed_state FROM machines m WHERE m.id=$1`, running.MachineID, "suspend-"+step).Scan(&checkpoints, &ops, &desired, &observed); e != nil || checkpoints != 0 || ops != 0 || desired != "running" || observed != "running" {
			t.Fatal(step, "refused suspension changed state", checkpoints, ops, desired, observed, e)
		}
	}
	suspendRefused("changed", hoststack.ReasonChanged)
	// Idle suspension is deferred, not failed: the bounded page continues.
	pr := terminalTestPrincipal(t, db, ctx, "operator")
	if _, e = s.SetIdlePolicy(ctx, pr, execProject, running.MachineID, IdlePolicy{1, 60, 0}); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `WITH interval_update AS (UPDATE machine_running_intervals SET accepted_at=clock_timestamp()-interval '90 seconds' WHERE machine_id=$1) UPDATE machine_idle_policies SET last_activity_at=clock_timestamp()-interval '90 seconds' WHERE machine_id=$1`, running.MachineID); e != nil {
		t.Fatal(e)
	}
	if e = s.ReconcileIdle(ctx); e != nil {
		t.Fatal("idle reconcile failed on a held stack", e)
	}
	var idleCheckpoints int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM machine_checkpoints WHERE machine_id=$1`, running.MachineID).Scan(&idleCheckpoints); e != nil || idleCheckpoints != 0 {
		t.Fatal("idle suspension on an unsanctioned stack", idleCheckpoints, e)
	}
	// The plan's JSON names the condition for operators.
	raw, _ := json.Marshal(p)
	if !strings.Contains(string(raw), `"host_stack":{"state":"changed"`) || !strings.Contains(string(raw), `"resume_refusal":"host_stack_changed"`) {
		t.Fatal("plan JSON", string(raw))
	}

	if e = hostStackHeartbeat(t, db, ctx, cert, unverified); e != nil {
		t.Fatal(e)
	}
	_, _, e = s.Resume(ctx, "operator", execProject, c.MachineID, "resume-unverified")
	expectHostStackRefusal(t, e, hoststack.ReasonUnverified)
	unchanged("unverified")
	suspendRefused("unverified", hoststack.ReasonUnverified)

	// Restoring the sanctioned stack: the same machine resumes normally.
	if e = hostStackHeartbeat(t, db, ctx, cert, sanctioned); e != nil {
		t.Fatal(e)
	}
	if p, e = s.NodeMaintenancePlan(ctx, "admin", "node-a"); e != nil || p.HostStack == nil || p.HostStack.ResumeRefusal != "" || len(p.HostStack.Choices) != 0 || !slices.Equal(planMachine(t, p, c.MachineID).Choices, []string{ChoiceResumeSameHostThenStop, ChoiceWait}) {
		t.Fatal("sanctioned plan", p.HostStack, e)
	}
	if rm := planMachine(t, p, running.MachineID); !slices.Equal(rm.Choices, []string{ChoiceStop, ChoiceSuspendSameHost, ChoiceWait}) {
		t.Fatal("sanctioned running machine choices", rm)
	}
	r, _, e := s.Resume(ctx, "operator", execProject, c.MachineID, "resume-sanctioned")
	if e != nil {
		t.Fatal("sanctioned resume", e)
	}
	current := *r.ResumeCommand

	// The stack changes again after admission: no launch authority and no
	// prelaunch refusal probe (which would record resume_refused).
	if e = hostStackHeartbeat(t, db, ctx, cert, changed); e != nil {
		t.Fatal(e)
	}
	_, e = s.AuthorizeResume(ctx, cert, r.ID, current.SHA256())
	expectHostStackRefusal(t, e, hoststack.ReasonChanged)
	_, _, e = s.CheckpointRefusalProbe(ctx, cert, current.OperationID, current.SHA256())
	expectHostStackRefusal(t, e, hoststack.ReasonChanged)
	var probe, observation sql.NullString
	var observed string
	if e = db.QueryRowContext(ctx, `SELECT k.refusal_probe::text,k.refusal_observation::text,m.observed_state FROM machine_checkpoints k JOIN machines m ON m.id=k.machine_id WHERE k.id=$1`, r.ID).Scan(&probe, &observation, &observed); e != nil || probe.Valid || observation.Valid || observed == "resume_refused" {
		t.Fatal("held resume probed or refused", probe, observation, observed, e)
	}
	if p, e = s.NodeMaintenancePlan(ctx, "admin", "node-a"); e != nil {
		t.Fatal(e)
	}
	if rm := planMachine(t, p, c.MachineID); !slices.Equal(rm.Refusals, []string{RefuseCheckpointInProgress, hoststack.ReasonChanged}) || !slices.Equal(rm.Choices, []string{ChoiceWait}) || !slices.Equal(p.HostStack.AffectedMachines, []string{c.MachineID}) {
		t.Fatal("held admitted resume", rm, p.HostStack)
	}
	// The held admitted resume is an affected machine.
	if !slices.Contains(p.HostStack.Choices, HostStackChoiceColdRestart) {
		t.Fatal("held admitted resume not offered a cold restart", p.HostStack.Choices)
	}

	// A node that does not report the guard (REV_S3 agent) is not refused by
	// it; the admitted resume is authorized as before.
	if e = hostStackHeartbeat(t, db, ctx, cert, ""); e != nil {
		t.Fatal(e)
	}
	if p, e = s.NodeMaintenancePlan(ctx, "admin", "node-a"); e != nil || p.HostStack != nil {
		t.Fatal("unreported guard in plan", p.HostStack, e)
	}
	if _, e = s.AuthorizeResume(ctx, cert, r.ID, current.SHA256()); e != nil {
		t.Fatal("authorize without a guard report", e)
	}

	// Disarm (review of #664): when the sanctioned stack cannot be restored,
	// the operator removes the baseline and the node reports unbaselined. The
	// held admitted resume is no longer held: it is authorized, and the
	// prelaunch refusal probe that records an incompatible checkpoint
	// resume_refused (where explicit recovery and abort start) is issued.
	if e = hostStackHeartbeat(t, db, ctx, cert, changed); e != nil {
		t.Fatal(e)
	}
	_, _, e = s.CheckpointRefusalProbe(ctx, cert, current.OperationID, current.SHA256())
	expectHostStackRefusal(t, e, hoststack.ReasonChanged)
	if e = hostStackHeartbeat(t, db, ctx, cert, `{"version":1,"state":"unbaselined","current_sha256":"`+h2+`"}`); e != nil {
		t.Fatal(e)
	}
	if p, e = s.NodeMaintenancePlan(ctx, "admin", "node-a"); e != nil || p.HostStack == nil || p.HostStack.State != hoststack.StateUnbaselined || p.HostStack.ResumeRefusal != "" || len(p.HostStack.Choices) != 0 || len(p.HostStack.AffectedMachines) != 0 {
		t.Fatal("disarmed plan", p.HostStack, e)
	}
	if _, e = s.AuthorizeResume(ctx, cert, r.ID, current.SHA256()); e != nil {
		t.Fatal("authorize after disarm", e)
	}
	if _, _, e = s.CheckpointRefusalProbe(ctx, cert, current.OperationID, current.SHA256()); e != nil {
		t.Fatal("refusal probe after disarm", e)
	}
}

// PostgreSQL's JSON operator returns SQL NULL for an absent field. A stored
// JSON null is a reported but unusable capability, even though both produce
// the same JSON value when projected into the observer's node object.
func TestHostStackStoredNullIsNotAbsence(t *testing.T) {
	s, db, ctx, cert, c, _ := execStoreFixture(t)
	collectionResumeAttempt(t, s, ctx, cert, c, "null-stack-suspend", nil, true)
	if err := hostStackHeartbeat(t, db, ctx, cert, ""); err != nil {
		t.Fatal(err)
	}
	check := func(present bool) {
		t.Helper()
		var reported bool
		if err := db.QueryRowContext(ctx, `SELECT (capabilities->'host_stack') IS NOT NULL FROM nodes WHERE id='node-a'`).Scan(&reported); err != nil || reported != present {
			t.Fatal("observer presence", reported, err)
		}
		stack, err := nodeHostStack(ctx, db, "node-a")
		if err != nil || (stack != nil) != present {
			t.Fatal("stored guard", stack, err)
		}
		if present {
			if stack.State != hoststack.StateUnverified {
				t.Fatal(stack)
			}
			_, _, err = s.Resume(ctx, "operator", execProject, c.MachineID, "resume-null-stack")
			expectHostStackRefusal(t, err, hoststack.ReasonUnverified)
		} else if err := hostStackResumeAdmissible(ctx, db, "node-a"); err != nil {
			t.Fatal(err)
		}
	}
	check(false)
	// Model an invalid stored report independently of heartbeat validation.
	if _, err := db.ExecContext(ctx, `UPDATE nodes SET capabilities=jsonb_set(capabilities,'{host_stack}','null'::jsonb) WHERE id='node-a'`); err != nil {
		t.Fatal(err)
	}
	check(true)
	if err := hostStackHeartbeat(t, db, ctx, cert, ""); err != nil {
		t.Fatal(err)
	}
	check(false)
	if _, replay, err := s.Resume(ctx, "operator", execProject, c.MachineID, "resume-after-omission"); err != nil || replay {
		t.Fatal("fresh resume after omission", replay, err)
	}
}
