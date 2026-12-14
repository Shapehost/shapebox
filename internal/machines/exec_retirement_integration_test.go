//go:build integration

package machines

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestexec"
)

func TestExecRetirementBatchesReceiptAndAck(t *testing.T) {
	s, db, ctx, cert, c, _ := execStoreFixture(t)
	row, _, e := s.AdmitExec(ctx, "operator", execProject, c.MachineID, "legacy-retained", execInput())
	if e != nil {
		t.Fatal(e)
	}
	source, e := s.NextExec(ctx, cert)
	if e != nil || source == nil {
		t.Fatal(e)
	}
	if _, e = s.CompleteExec(ctx, cert, *source, execResult(*source)); e != nil {
		t.Fatal(e)
	}
	window := time.Now().Add(-time.Hour).Unix()
	_, e = db.ExecContext(ctx, `INSERT INTO machine_execs(id,project_id,machine_id,requester_user_id,request_key,request_sha256,node_id,start_operation_id,assignment_id,command_sha256,issued_at,expires_at,private_until,status,result_sha256,completion,request_window_unix,helper_retirement_eligible) SELECT lpad(to_hex(g),32,'0'),project_id,machine_id,requester_user_id,'exec-v2-'||($2::bigint)::text||'-'||lpad(to_hex(g),64,'0'),request_sha256,node_id,start_operation_id,assignment_id,command_sha256,to_timestamp($2::double precision),to_timestamp($2::double precision)+interval '5 minutes',to_timestamp($2::double precision)+interval '20 minutes','completed',result_sha256,jsonb_set(completion,'{exec_id}',to_jsonb(lpad(to_hex(g),32,'0'))),$2::bigint,true FROM machine_execs CROSS JOIN generate_series(1,67)g WHERE id=$1`, row.ID, window)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE machine_execs SET helper_retirement_eligible=false WHERE id=lpad(to_hex(67),32,'0')`); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE machine_execs SET status='unknown' WHERE id=lpad(to_hex(66),32,'0')`); e != nil {
		t.Fatal(e)
	}
	pending, _, e := s.AdmitExec(ctx, "operator", execProject, c.MachineID, fmt.Sprintf("exec-v2-%d-%s", time.Now().Unix(), strings.Repeat("e", 64)), execInput())
	if e != nil {
		t.Fatal(e)
	}
	count := func(want int) {
		t.Helper()
		var n int
		if e := db.QueryRowContext(ctx, `SELECT count(*) FROM machine_execs`).Scan(&n); e != nil || n != want {
			t.Fatal("row count", n, want, e)
		}
	}
	count(69)
	batch, e := s.NextExecRetirement(ctx, cert)
	if e != nil || batch == nil {
		t.Fatal(batch, e)
	}
	if len(batch.Command.Entries) != 64 || batch.Command.Sequence != 1 || batch.Command.OwnerOperationID != c.OperationID {
		t.Fatal(batch)
	}
	if _, _, e = s.Stop(ctx, "operator", execProject, c.MachineID, "stop-during-retirement"); !errors.Is(e, ErrExecRetirementPending) {
		t.Fatal("lifecycle did not return exact rollback proof", e)
	}
	again, e := s.NextExecRetirement(ctx, cert)
	if e != nil || again.Command.RetirementID != batch.Command.RetirementID {
		t.Fatal("pending replay", e)
	}
	grant, e := s.AuthorizeExecRetirement(ctx, cert, batch.Command)
	if e != nil || grant.Payload.Scope != executiongrant.ExecRetirementScope {
		t.Fatal(grant, e)
	}
	if _, e = s.AckExecRetirement(ctx, cert, batch.Command); e == nil {
		t.Fatal("ACK before helper receipt")
	}
	count(69)
	hash, _ := batch.Command.SHA256()
	receipt := guestexec.RetirementReceipt{RetiredCount: uint64(len(batch.Command.Entries)), Version: 1, RetirementID: batch.Command.RetirementID, CommandSHA256: hash, OwnerOperationID: c.OperationID, Sequence: 1, RejectThroughUnix: batch.Command.RejectThroughUnix, CompletedAt: time.Now().UTC()}
	bad := receipt
	bad.CommandSHA256 = strings.Repeat("f", 64)
	if _, e = s.CompleteExecRetirement(ctx, cert, batch.Command, bad); e == nil {
		t.Fatal("foreign receipt")
	}
	count(69)
	if _, e = s.CompleteExecRetirement(ctx, cert, batch.Command, receipt); e != nil {
		t.Fatal(e)
	}
	count(5)
	if _, e = s.CompleteExecRetirement(ctx, cert, batch.Command, receipt); e != nil {
		t.Fatal("lost reply replay", e)
	}
	again, e = s.NextExecRetirement(ctx, cert)
	if e != nil || again.Command.RetirementID != batch.Command.RetirementID || again.Receipt == nil {
		t.Fatal("next bypassed ACK", e)
	}
	if _, e = s.AckExecRetirement(ctx, cert, batch.Command); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AckExecRetirement(ctx, cert, batch.Command); e != nil {
		t.Fatal("ACK replay", e)
	}
	second, e := s.NextExecRetirement(ctx, cert)
	if e != nil || second == nil || len(second.Command.Entries) != 1 || second.Command.Sequence != 2 || second.Command.RetiredBefore != 64 {
		t.Fatal(second, e)
	}
	if _, e = s.GetExec(ctx, "operator", execProject, c.MachineID, row.ID); e != nil {
		t.Fatal("legacy lost", e)
	}
	if _, e = s.AuthorizeExec(ctx, cert, pending.ID, pending.CommandSHA256); e != nil {
		t.Fatal("current pending rejected by floor", e)
	}
	current, e := s.NextExec(ctx, cert)
	if e != nil || current == nil {
		t.Fatal(e)
	}
	marked := execResult(*current)
	marked.RetirementVersion = 1
	if _, e = s.CompleteExec(ctx, cert, *current, marked); e != nil {
		t.Fatal("eligible original completion", e)
	}
	var eligible bool
	if e = db.QueryRowContext(ctx, `SELECT helper_retirement_eligible FROM machine_execs WHERE id=$1`, pending.ID).Scan(&eligible); e != nil || !eligible {
		t.Fatal("helper marker not retained", e)
	}
	if _, _, e = s.AdmitExec(ctx, "operator", execProject, c.MachineID, fmt.Sprintf("exec-v2-%d-%s", window, strings.Repeat("0", 63)+"1"), execInput()); e == nil {
		t.Fatal("retired identity resurrected")
	}
}

// execRetirementBatch admits and completes one guest exec of the fixture
// machine, ages it into the retirement window and returns the first
// retirement batch of the start operation.
func execRetirementBatch(t *testing.T, s *Store, db *sql.DB, ctx context.Context, cert *x509.Certificate, c Command) *ExecRetirement {
	t.Helper()
	seedExecRetirement(t, s, db, ctx, cert, c)
	batch, e := s.NextExecRetirement(ctx, cert)
	if e != nil || batch == nil || len(batch.Command.Entries) != 2 {
		t.Fatal(batch, e)
	}
	return batch
}

func seedExecRetirement(t *testing.T, s *Store, db *sql.DB, ctx context.Context, cert *x509.Certificate, c Command) {
	t.Helper()
	row, _, e := s.AdmitExec(ctx, "operator", execProject, c.MachineID, "legacy-retained", execInput())
	if e != nil {
		t.Fatal(e)
	}
	source, e := s.NextExec(ctx, cert)
	if e != nil || source == nil {
		t.Fatal(e)
	}
	if _, e = s.CompleteExec(ctx, cert, *source, execResult(*source)); e != nil {
		t.Fatal(e)
	}
	window := time.Now().Add(-time.Hour).Unix()
	if _, e = db.ExecContext(ctx, `INSERT INTO machine_execs(id,project_id,machine_id,requester_user_id,request_key,request_sha256,node_id,start_operation_id,assignment_id,command_sha256,issued_at,expires_at,private_until,status,result_sha256,completion,request_window_unix,helper_retirement_eligible) SELECT lpad(to_hex(g),32,'0'),project_id,machine_id,requester_user_id,'exec-v2-'||($2::bigint)::text||'-'||lpad(to_hex(g),64,'0'),request_sha256,node_id,start_operation_id,assignment_id,command_sha256,to_timestamp($2::double precision),to_timestamp($2::double precision)+interval '5 minutes',to_timestamp($2::double precision)+interval '20 minutes','completed',result_sha256,jsonb_set(completion,'{exec_id}',to_jsonb(lpad(to_hex(g),32,'0'))),$2::bigint,true FROM machine_execs CROSS JOIN generate_series(1,2)g WHERE id=$1`, row.ID, window); e != nil {
		t.Fatal(e)
	}
}

// TestExecRetirementWithoutReportedGeneration: a node whose last heartbeat
// carried no generation has a NULL reported_generation. retirement-next then
// has nothing to deliver and retirement-authorize conflicts; both answered
// 503 (a NULL scanned into a string), and the node agent's ReconcileExec
// stops at that error before delivering saved exec results (#661 review).
func TestExecRetirementWithoutReportedGeneration(t *testing.T) {
	s, db, ctx, cert, c, _ := execStoreFixture(t)
	var generation string
	if e := db.QueryRowContext(ctx, `SELECT reported_generation FROM nodes WHERE id='node-a'`).Scan(&generation); e != nil {
		t.Fatal(e)
	}
	clear := func() {
		t.Helper()
		if _, e := db.ExecContext(ctx, `UPDATE nodes SET reported_generation=NULL WHERE id='node-a'`); e != nil {
			t.Fatal(e)
		}
	}
	clear()
	if r, e := s.NextExecRetirement(ctx, cert); e != nil || r != nil {
		t.Fatalf("next without a generation and no pending retirement: %v, %v; want nothing to retire", r, e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET reported_generation=$1 WHERE id='node-a'`, generation); e != nil {
		t.Fatal(e)
	}
	batch := execRetirementBatch(t, s, db, ctx, cert, c)
	clear()
	if _, e := s.AuthorizeExecRetirement(ctx, cert, batch.Command); !errors.Is(e, ErrConflict) {
		t.Fatalf("authorize without a generation: %v, want ErrConflict", e)
	}
	// The pending batch is still replayed: it holds lifecycle authority.
	if r, e := s.NextExecRetirement(ctx, cert); e != nil || r == nil || r.Command.RetirementID != batch.Command.RetirementID {
		t.Fatalf("pending replay without a generation: %v, %v", r, e)
	}
}

// TestExecRetirementRefusesForeignCertificateBeforeLocks pins the lock order
// of execRetirementTx (SEC-64 residual, #661 review): another enrolled node's
// valid certificate and a never-enrolled certificate naming a real retirement
// are refused without waiting for the project's guest-exec lock, which a
// third connection holds. The retirement's own node still waits for it (the
// control), so the lock is really held.
func TestExecRetirementRefusesForeignCertificateBeforeLocks(t *testing.T) {
	s, db, ctx, cert, c, _ := execStoreFixture(t)
	batch := execRetirementBatch(t, s, db, ctx, cert, c)
	other := crossNodeCert(t, db, ctx)
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	der, e := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	stranger, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	hold, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer hold.Rollback()
	if e = execLock(ctx, hold, "guest-exec-project:"+execProject); e != nil {
		t.Fatal(e)
	}
	hash, _ := batch.Command.SHA256()
	receipt := guestexec.RetirementReceipt{RetiredCount: uint64(len(batch.Command.Entries)), Version: 1, RetirementID: batch.Command.RetirementID, CommandSHA256: hash, OwnerOperationID: batch.Command.OwnerOperationID, Sequence: 1, RejectThroughUnix: batch.Command.RejectThroughUnix, CompletedAt: time.Now().UTC()}
	routes := map[string]func(context.Context, *x509.Certificate) error{
		"authorize": func(c context.Context, x *x509.Certificate) error {
			_, e := s.AuthorizeExecRetirement(c, x, batch.Command)
			return e
		},
		"complete": func(c context.Context, x *x509.Certificate) error {
			_, e := s.CompleteExecRetirement(c, x, batch.Command, receipt)
			return e
		},
		"ack": func(c context.Context, x *x509.Certificate) error {
			_, e := s.AckExecRetirement(c, x, batch.Command)
			return e
		},
	}
	for name, call := range routes {
		for _, v := range []struct {
			name string
			cert *x509.Certificate
		}{{"another node's valid certificate", other}, {"never-enrolled certificate", stranger}} {
			c, cancel := context.WithTimeout(ctx, 5*time.Second)
			started := time.Now()
			e := call(c, v.cert)
			cancel()
			if !errors.Is(e, ErrUnauthorized) || time.Since(started) > 2*time.Second {
				t.Fatalf("%s with %s while the guest-exec lock is held: %v after %s, want ErrUnauthorized without waiting", name, v.name, e, time.Since(started))
			}
		}
		c, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		e := call(c, cert)
		cancel()
		if e == nil || errors.Is(e, ErrUnauthorized) {
			t.Fatalf("%s: the retirement's own node did not wait for the held guest-exec lock: %v", name, e)
		}
	}
}
