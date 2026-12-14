//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func vmmExitReport(c Command, class string) VMMExitReport {
	return VMMExitReport{Version: 1, OperationID: c.OperationID, CommandSHA256: c.SHA256(), Class: class}
}

// vmmExitHoldings snapshots every row a dead-VMM report must not change:
// the machine, its reservations, its operation and the node capacity.
func vmmExitHoldings(t *testing.T, db *sql.DB, ctx context.Context, machine string) string {
	t.Helper()
	var raw string
	if e := db.QueryRowContext(ctx, `SELECT jsonb_build_array(
 (SELECT to_jsonb(m) FROM machines m WHERE m.id=$1),
 (SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY r.machine_id),'[]'::jsonb) FROM machine_reservations r WHERE r.machine_id=$1),
 (SELECT to_jsonb(o) FROM operations o JOIN machines m ON m.current_operation_id=o.id WHERE m.id=$1),
 (SELECT COALESCE(jsonb_agg(to_jsonb(c) ORDER BY c.node_id),'[]'::jsonb) FROM node_capacities c),
 (SELECT count(*) FROM machine_runtime_observations),
 (SELECT count(*) FROM outbox_events))::text`, machine).Scan(&raw); e != nil {
		t.Fatal(e)
	}
	return raw
}

func vmmExitListed(t *testing.T, s *Store, ctx context.Context, machine string) Machine {
	t.Helper()
	list, e := s.List(ctx, "viewer", "project")
	if e != nil {
		t.Fatal(e)
	}
	for _, m := range list {
		if m.ID == machine {
			return m
		}
	}
	t.Fatal("machine not listed", machine)
	return Machine{}
}

// INS-40: a node's dead-VMM report is recorded for its own current
// incarnation and shown as vmm_exit, while the machine's state,
// reservations, operation and node capacity stay exactly as they were.
func TestRecordVMMExitShowsClassAndKeepsCapacity(t *testing.T) {
	s, db, ctx, cert, c := observationFixture(t)
	if _, _, e := s.ObserveRuntime(ctx, cert, runtimeReport(c, "running", true)); e != nil {
		t.Fatal(e)
	}
	if m := vmmExitListed(t, s, ctx, c.MachineID); m.VMMExit != nil {
		t.Fatal("vmm_exit before any report", m.VMMExit)
	}
	before := vmmExitHoldings(t, db, ctx, c.MachineID)
	replay, e := s.RecordVMMExit(ctx, cert, vmmExitReport(c, hostruntime.VMMExitOOMOwnLimit))
	if e != nil || replay {
		t.Fatal(replay, e)
	}
	m := vmmExitListed(t, s, ctx, c.MachineID)
	if m.VMMExit == nil || m.VMMExit.Class != hostruntime.VMMExitOOMOwnLimit || m.VMMExit.ReportedAt.IsZero() || m.ObservedState != "running" || m.DesiredState != "running" {
		t.Fatalf("listed %+v vmm_exit %+v", m, m.VMMExit)
	}
	for _, commit := range []bool{false, true} {
		fault := unconfirmedRelease(t, ctx, s, commit)
		again, err := fault.RecordVMMExit(ctx, cert, vmmExitReport(c, hostruntime.VMMExitOOMOwnLimit))
		checkRecoveryError(t, "exit replay", err, again)
	}
	if replay, e = s.RecordVMMExit(ctx, cert, vmmExitReport(c, hostruntime.VMMExitOOMOwnLimit)); e != nil || !replay {
		t.Fatal("identical report is not a replay", replay, e)
	}
	first := m.VMMExit.ReportedAt
	if m = vmmExitListed(t, s, ctx, c.MachineID); m.VMMExit == nil || !m.VMMExit.ReportedAt.Equal(first) {
		t.Fatal("replay moved reported_at", m.VMMExit, first)
	}
	if replay, e = s.RecordVMMExit(ctx, cert, vmmExitReport(c, hostruntime.VMMExitOOMAncestor)); e != nil || replay {
		t.Fatal("class change", replay, e)
	}
	// #713 review: reported_at is the time of the class now shown, not of
	// the first report.
	if m = vmmExitListed(t, s, ctx, c.MachineID); m.VMMExit == nil || m.VMMExit.Class != hostruntime.VMMExitOOMAncestor || !m.VMMExit.ReportedAt.After(first) {
		t.Fatal("class not replaced, or reported_at not its time", m.VMMExit, first)
	}
	if after := vmmExitHoldings(t, db, ctx, c.MachineID); after != before {
		t.Fatalf("report changed machine state or capacity\nbefore %s\n after %s", before, after)
	}
	var rows int
	var class, node string
	if e = db.QueryRowContext(ctx, `SELECT count(*),max(class),max(node_id) FROM machine_vmm_exits WHERE machine_id=$1 AND operation_id=$2`, c.MachineID, c.OperationID).Scan(&rows, &class, &node); e != nil || rows != 1 || class != hostruntime.VMMExitOOMAncestor || node != "node-a" {
		t.Fatal(rows, class, node, e)
	}
	// Provenance: the table holds only identifiers, the host enum and times;
	// the schema refuses any other class.
	var columns string
	if e = db.QueryRowContext(ctx, `SELECT string_agg(column_name,',' ORDER BY ordinal_position) FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='machine_vmm_exits'`).Scan(&columns); e != nil || columns != "operation_id,machine_id,node_id,class,first_recorded_at,recorded_at" {
		t.Fatal("columns", columns, e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE machine_vmm_exits SET class='guest says oom' WHERE operation_id=$1`, c.OperationID); e == nil {
		t.Fatal("schema accepted a free-form class")
	}

	for name, in := range map[string]VMMExitReport{
		"version":     {Version: 2, OperationID: c.OperationID, CommandSHA256: c.SHA256(), Class: hostruntime.VMMExitExited},
		"class":       vmmExitReport(c, "oom"),
		"empty class": vmmExitReport(c, ""),
		"digest":      {Version: 1, OperationID: c.OperationID, CommandSHA256: "x", Class: hostruntime.VMMExitExited},
		"operation":   {Version: 1, OperationID: "../" + c.OperationID, CommandSHA256: c.SHA256(), Class: hostruntime.VMMExitExited},
	} {
		if _, e = s.RecordVMMExit(ctx, cert, in); !errors.Is(e, ErrInvalid) {
			t.Fatalf("%s: %v, want ErrInvalid", name, e)
		}
	}
	other := vmmExitReport(c, hostruntime.VMMExitExited)
	other.CommandSHA256 = strings.Repeat("e", 64)
	if _, e = s.RecordVMMExit(ctx, cert, other); !errors.Is(e, ErrConflict) {
		t.Fatal("another command digest", e)
	}
	unknown := vmmExitReport(c, hostruntime.VMMExitExited)
	unknown.OperationID = strings.Repeat("9", 32)
	if _, e = s.RecordVMMExit(ctx, cert, unknown); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("unknown operation", e)
	}
	if after := vmmExitHoldings(t, db, ctx, c.MachineID); after != before {
		t.Fatal("refused report changed state")
	}
}

// An unacknowledged assignment, a stale incarnation and a deleted machine
// refuse; a stale row is not shown and is drained by a later report.
func TestRecordVMMExitBindsCurrentIncarnation(t *testing.T) {
	s, db, ctx, cert, c := observationFixture(t)
	if _, e := s.RecordVMMExit(ctx, cert, vmmExitReport(c, hostruntime.VMMExitSignaled)); e != nil {
		t.Fatal(e)
	}
	// A second machine whose assignment the node has not acknowledged.
	template := vmmExitTemplate(t, db, ctx, c.MachineID)
	if _, _, e := s.Create(ctx, "operator", "project", strings.Repeat("6", 32), template); e != nil {
		t.Fatal(e)
	}
	second, e := s.NextCommand(ctx, cert)
	if e != nil || second == nil {
		t.Fatal(second, e)
	}
	if _, e = s.RecordVMMExit(ctx, cert, vmmExitReport(*second, hostruntime.VMMExitSignaled)); !errors.Is(e, ErrConflict) {
		t.Fatal("unacknowledged assignment", e)
	}
	if _, e = s.AckCommand(ctx, cert, second.OperationID, second.SHA256()); e != nil {
		t.Fatal(e)
	}
	// The first machine moves to another incarnation.
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	next := strings.Repeat("8", 32)
	for _, q := range []string{
		`SET LOCAL session_replication_role=replica`,
		`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES('` + next + `','project','machine.start','ins40-next',decode(repeat('a',64),'hex'),'{}')`,
		`UPDATE machines SET current_operation_id='` + next + `' WHERE id='` + c.MachineID + `'`,
	} {
		if _, e = tx.ExecContext(ctx, q); e != nil {
			t.Fatal(e, q)
		}
	}
	if e = tx.Commit(); e != nil {
		t.Fatal(e)
	}
	if m := vmmExitListed(t, s, ctx, c.MachineID); m.VMMExit != nil {
		t.Fatal("stale incarnation's class shown", m.VMMExit)
	}
	if _, e = s.RecordVMMExit(ctx, cert, vmmExitReport(c, hostruntime.VMMExitExited)); !errors.Is(e, ErrConflict) {
		t.Fatal("stale incarnation", e)
	}
	if _, e = s.RecordVMMExit(ctx, cert, vmmExitReport(*second, hostruntime.VMMExitUnknown)); e != nil {
		t.Fatal(e)
	}
	var stale, kept int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE operation_id=$1),count(*) FILTER (WHERE operation_id=$2) FROM machine_vmm_exits`, c.OperationID, second.OperationID).Scan(&stale, &kept); e != nil || stale != 0 || kept != 1 {
		t.Fatal("retention", stale, kept, e)
	}
	// A deleted machine refuses.
	if tx, e = db.BeginTx(ctx, nil); e != nil {
		t.Fatal(e)
	}
	for _, q := range []string{`SET LOCAL session_replication_role=replica`, `UPDATE machines SET observed_state='deleted' WHERE id='` + second.MachineID + `'`} {
		if _, e = tx.ExecContext(ctx, q); e != nil {
			t.Fatal(e, q)
		}
	}
	if e = tx.Commit(); e != nil {
		t.Fatal(e)
	}
	if _, e = s.RecordVMMExit(ctx, cert, vmmExitReport(*second, hostruntime.VMMExitExited)); !errors.Is(e, ErrConflict) {
		t.Fatal("deleted machine", e)
	}
	// #713 review: the deleted machine's row is drained by the next
	// accepted report, here the first machine back on its incarnation.
	if tx, e = db.BeginTx(ctx, nil); e != nil {
		t.Fatal(e)
	}
	for _, q := range []string{`SET LOCAL session_replication_role=replica`, `UPDATE machines SET current_operation_id='` + c.OperationID + `' WHERE id='` + c.MachineID + `'`} {
		if _, e = tx.ExecContext(ctx, q); e != nil {
			t.Fatal(e, q)
		}
	}
	if e = tx.Commit(); e != nil {
		t.Fatal(e)
	}
	if _, e = s.RecordVMMExit(ctx, cert, vmmExitReport(c, hostruntime.VMMExitExited)); e != nil {
		t.Fatal(e)
	}
	if e = db.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE operation_id=$1),count(*) FILTER (WHERE operation_id=$2) FROM machine_vmm_exits`, second.OperationID, c.OperationID).Scan(&stale, &kept); e != nil || stale != 0 || kept != 1 {
		t.Fatal("deleted machine's row retained", stale, kept, e)
	}
}

func vmmExitTemplate(t *testing.T, db *sql.DB, ctx context.Context, machine string) string {
	t.Helper()
	var template string
	if e := db.QueryRowContext(ctx, `SELECT template_id FROM machines WHERE id=$1`, machine).Scan(&template); e != nil {
		t.Fatal(e)
	}
	return template
}

// SEC-05/SEC-63: another node, or a never-enrolled certificate, naming the
// victim's machine gets the unknown-operation answer without waiting for
// the machine row lock its own node waits for.
func TestRecordVMMExitRefusesForeignNodeBeforeLock(t *testing.T) {
	s, db, ctx, cert, c := observationFixture(t)
	other := crossNodeCert(t, db, ctx)
	unknown := vmmExitReport(c, hostruntime.VMMExitExited)
	unknown.OperationID = strings.Repeat("9", 32)
	for _, x := range []*x509.Certificate{cert, other} {
		if _, e := s.RecordVMMExit(ctx, x, unknown); !errors.Is(e, ErrUnauthorized) {
			t.Fatal("unknown operation", e)
		}
	}
	hold, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer hold.Rollback()
	if _, e = hold.ExecContext(ctx, `SELECT 1 FROM machines WHERE id=$1 FOR UPDATE`, c.MachineID); e != nil {
		t.Fatal(e)
	}
	requireRefusedBeforeLock(t, ctx, "the machine row lock", cert, other, map[string]func(context.Context, *x509.Certificate) error{
		"commands/vmm-exit": func(ctx context.Context, x *x509.Certificate) error {
			_, e := s.RecordVMMExit(ctx, x, vmmExitReport(c, hostruntime.VMMExitOOMOwnLimit))
			return e
		},
	})
	hold.Rollback()
	var n int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM machine_vmm_exits`).Scan(&n); e != nil || n != 0 {
		t.Fatal("refused report recorded", n, e)
	}
}

// A reboot-fenced machine accepts no report; once the fence is gone the
// same report is recorded.
func TestRecordVMMExitRefusesRebootFencedMachine(t *testing.T) {
	s, db, ctx, cert, c := observationFixture(t)
	unfence := fencePublicationSource(t, db, ctx, "node-a", "project", c.MachineID)
	if _, e := s.RecordVMMExit(ctx, cert, vmmExitReport(c, hostruntime.VMMExitOOMOwnLimit)); !errors.Is(e, ErrConflict) {
		t.Fatal("fenced machine", e)
	}
	var n int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM machine_vmm_exits`).Scan(&n); e != nil || n != 0 {
		t.Fatal(n, e)
	}
	unfence()
	if _, e := s.RecordVMMExit(ctx, cert, vmmExitReport(c, hostruntime.VMMExitOOMOwnLimit)); e != nil {
		t.Fatal(e)
	}
}

// #713 review: retention only drops rows whose incarnation is no longer
// current. Another machine's current row survives every report of this
// machine, including class changes, and stays shown on that machine.
func TestRecordVMMExitRetentionKeepsOtherMachinesCurrentRow(t *testing.T) {
	s, db, ctx, cert, c := observationFixture(t)
	template := vmmExitTemplate(t, db, ctx, c.MachineID)
	if _, _, e := s.Create(ctx, "operator", "project", strings.Repeat("6", 32), template); e != nil {
		t.Fatal(e)
	}
	second, e := s.NextCommand(ctx, cert)
	if e != nil || second == nil {
		t.Fatal(second, e)
	}
	if _, e = s.AckCommand(ctx, cert, second.OperationID, second.SHA256()); e != nil {
		t.Fatal(e)
	}
	if _, e = s.RecordVMMExit(ctx, cert, vmmExitReport(*second, hostruntime.VMMExitOOMAncestor)); e != nil {
		t.Fatal(e)
	}
	for _, class := range []string{hostruntime.VMMExitOOMOwnLimit, hostruntime.VMMExitOOMOwnLimit, hostruntime.VMMExitExited} {
		if _, e = s.RecordVMMExit(ctx, cert, vmmExitReport(c, class)); e != nil {
			t.Fatal(class, e)
		}
	}
	var mine, others int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE operation_id=$1),count(*) FILTER (WHERE operation_id=$2 AND machine_id=$3 AND class=$4) FROM machine_vmm_exits`, c.OperationID, second.OperationID, second.MachineID, hostruntime.VMMExitOOMAncestor).Scan(&mine, &others); e != nil || mine != 1 || others != 1 {
		t.Fatal("retention dropped another machine's current row", mine, others, e)
	}
	if m := vmmExitListed(t, s, ctx, second.MachineID); m.VMMExit == nil || m.VMMExit.Class != hostruntime.VMMExitOOMAncestor {
		t.Fatal("other machine's class not shown", m.VMMExit)
	}
}
