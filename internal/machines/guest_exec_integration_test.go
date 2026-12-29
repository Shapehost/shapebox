//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestexec"
)

const execProject = "11111111111111111111111111111111"

func execStoreFixture(t *testing.T) (*Store, *sql.DB, context.Context, *x509.Certificate, Command, Template) {
	t.Helper()
	return execStoreFixtureWithCert(t, deliveryCert)
}

func execStoreFixtureWithCert(t *testing.T, enroll func(*testing.T, *sql.DB, context.Context, string) *x509.Certificate) (*Store, *sql.DB, context.Context, *x509.Certificate, Command, Template) {
	t.Helper()
	s, db, ctx, policy := admissionFixture(t)
	if _, e := db.ExecContext(ctx, `INSERT INTO projects(id,name) VALUES($1,'Exec')`, execProject); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'operator','operator'),($1,'viewer','viewer')`, execProject); e != nil {
		t.Fatal(e)
	}
	if e := s.ConfigureQuota(ctx, "admin", execProject, Quota{Pool: "lab", Machines: 20, VCPUs: 100, MemoryMiB: 100000, DiskMiB: 100000}); e != nil {
		t.Fatal(e)
	}
	if e := s.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 10, MemoryMiB: 10000, DiskMiB: 10000}); e != nil {
		t.Fatal(e)
	}
	template := admissionTemplate(t, s, ctx, policy, TemplateSpec{Name: "exec", Pool: "lab", ArtifactPolicyID: policy, VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512})
	cert := enroll(t, db, ctx, "node-a")
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	s = NewStoreWithSigner(db, signer)
	c := execStoreMachine(t, s, ctx, cert, template, "initial")
	return s, db, ctx, cert, c, template
}
func execStoreMachine(t *testing.T, s *Store, ctx context.Context, cert *x509.Certificate, template Template, key string) Command {
	t.Helper()
	m, _, e := s.Create(ctx, "operator", execProject, key, template.ID)
	if e != nil {
		t.Fatal(e)
	}
	c, e := s.NextCommand(ctx, cert)
	if e != nil || c == nil || c.MachineID != m.ID {
		t.Fatal(c, e)
	}
	if _, e = s.AckCommand(ctx, cert, c.OperationID, c.SHA256()); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.ObserveRuntime(ctx, cert, runtimeReport(*c, "running", true)); e != nil {
		t.Fatal(e)
	}
	return *c
}
func execInput() ExecInput {
	return ExecInput{Argv: []string{"/bin/echo", "private-value"}, Env: []string{"Z=last", "A=first"}, Cwd: "/", TimeoutMS: 1000, MaxOutputBytes: 1024}
}
func execResult(c guestexec.Command) guestexec.Result {
	hash, _ := c.SHA256()
	zero := 0
	return guestexec.Result{Version: 1, ExecID: c.ExecID, CommandSHA256: hash, Status: "completed", ExitCode: &zero, Stdout: []byte("private-output"), StartedAt: c.IssuedAt, CompletedAt: c.IssuedAt.Add(time.Millisecond)}
}
func TestExecAdmissionReplayAndPrivateIsolation(t *testing.T) {
	s, db, ctx, cert, c, _ := execStoreFixture(t)
	input := execInput()
	r, replay, e := s.AdmitExec(ctx, "operator", execProject, c.MachineID, "exec-key", input)
	if e != nil || replay || r.Status != "pending" {
		t.Fatal(r, replay, e)
	}
	input.Env = []string{"A=first", "Z=last"}
	again, replay, e := s.AdmitExec(ctx, "operator", execProject, c.MachineID, "exec-key", input)
	if e != nil || !replay || !reflect.DeepEqual(r, again) {
		t.Fatal("unstable canonical replay", again, e)
	}
	// SEC-07: exec rows are pruned by retention; the event keeps who ran
	// which command digest, and never argv, environment or output.
	if ev := wantAudit(t, ctx, db, "exec.start", "operator", execProject, c.MachineID, ""); detail(ev, "exec_id") != r.ID || detail(ev, "command_sha256") != r.CommandSHA256 || len(r.CommandSHA256) != 64 || auditMentions(t, ctx, db, "A=first") || auditMentions(t, ctx, db, "private-value") {
		t.Fatal("exec event", ev)
	}
	input.Argv = []string{"/bin/true"}
	if _, _, e = s.AdmitExec(ctx, "operator", execProject, c.MachineID, "exec-key", input); !errors.Is(e, ErrConflict) {
		t.Fatal("changed key accepted", e)
	}
	for _, actor := range []string{"viewer", "foreign", "admin"} {
		if _, e = s.GetExec(ctx, actor, execProject, c.MachineID, r.ID); !errors.Is(e, ErrUnauthorized) {
			t.Fatal(actor, e)
		}
		if _, _, e = s.AdmitExec(ctx, actor, execProject, c.MachineID, "exec-key", execInput()); !errors.Is(e, ErrUnauthorized) {
			t.Fatal(actor, e)
		}
	}
	command, e := s.NextExec(ctx, cert)
	if e != nil || command == nil || command.ExecID != r.ID {
		t.Fatal(command, e)
	}
	hash, _ := command.SHA256()
	// Another node's valid certificate naming this pending exec gets the
	// unknown-exec answer and no grant (SEC-05).
	other := crossNodeCert(t, db, ctx)
	if _, e = s.AuthorizeExec(ctx, other, r.ID, hash); !errors.Is(e, ErrConflict) {
		t.Fatal("other node's pending exec", e)
	}
	if _, e = s.AuthorizeExec(ctx, other, strings.Repeat("e", 32), hash); !errors.Is(e, ErrConflict) {
		t.Fatal("unknown exec", e)
	}
	grant, e := s.AuthorizeExec(ctx, cert, r.ID, hash)
	if e != nil {
		t.Fatal(e)
	}
	if e = executiongrant.VerifyExecFor(s.signer.PublicKey(), grant, hash, command.NodeID, command.NodeGenerationSHA256, command.StartOperationID, command.ExecID, time.Now()); e != nil {
		t.Fatal(e)
	}
	receipt, e := s.CompleteExec(ctx, cert, *command, execResult(*command))
	if e != nil {
		t.Fatal(e)
	}
	second, e := s.CompleteExec(ctx, cert, *command, execResult(*command))
	if e != nil || !reflect.DeepEqual(receipt, second) {
		t.Fatal(second, e)
	}
	got, e := s.GetExec(ctx, "operator", execProject, c.MachineID, r.ID)
	if e != nil || got.Result == nil || string(got.Result.Stdout) != "private-output" {
		t.Fatal(got, e)
	}
	changed := execResult(*command)
	changed.Stdout = []byte("changed")
	if _, e = s.CompleteExec(ctx, cert, *command, changed); !errors.Is(e, ErrConflict) {
		t.Fatal("terminal result overwritten", e)
	}
	var leaked bool
	if e = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM outbox_events WHERE payload::text LIKE '%private-value%' OR payload::text LIKE '%private-output%')`).Scan(&leaked); e != nil || leaked {
		t.Fatal("private data in outbox", e)
	}
	if _, e = s.GetExec(ctx, "operator", "project", c.MachineID, r.ID); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("cross-project read", e)
	}
}
func TestExecGrantRechecksRequesterAndRuntime(t *testing.T) {
	for _, reason := range []string{"viewer", "disabled", "stale", "stop", "generation", "qualification", "revoked"} {
		t.Run(reason, func(t *testing.T) {
			s, db, ctx, cert, c, _ := execStoreFixture(t)
			r, _, e := s.AdmitExec(ctx, "operator", execProject, c.MachineID, "key", execInput())
			if e != nil {
				t.Fatal(e)
			}
			command, e := s.NextExec(ctx, cert)
			if e != nil || command == nil {
				t.Fatal(e)
			}
			switch reason {
			case "viewer":
				_, e = db.ExecContext(ctx, `UPDATE project_memberships SET role='viewer' WHERE project_id=$1 AND user_id='operator'`, execProject)
			case "disabled":
				_, e = db.ExecContext(ctx, `UPDATE auth_users SET disabled_at=clock_timestamp() WHERE id='operator'`)
			case "stale":
				_, e = db.ExecContext(ctx, `UPDATE machines SET observed_at=clock_timestamp()-interval '3 minutes' WHERE id=$1`, c.MachineID)
			case "stop":
				_, _, e = s.Stop(ctx, "operator", execProject, c.MachineID, "stop")
			case "generation":
				_, e = db.ExecContext(ctx, `UPDATE nodes SET reported_generation=repeat('f',64)`)
			case "qualification":
				_, e = db.ExecContext(ctx, `UPDATE nodes SET qualification_valid_until=clock_timestamp()-interval '1 second'`)
			case "revoked":
				_, e = db.ExecContext(ctx, `UPDATE node_certificates SET status='retired' WHERE node_id='node-a'`)
			}
			if e != nil {
				t.Fatal(e)
			}
			if _, e = s.AuthorizeExec(ctx, cert, r.ID, r.CommandSHA256); e == nil {
				t.Fatal("stale grant authorized", reason)
			}
			_, e = s.CompleteExec(ctx, cert, *command, execResult(*command))
			if reason == "revoked" {
				if !errors.Is(e, ErrUnauthorized) {
					t.Fatal("revoked historical ACK", e)
				}
			} else if e != nil {
				t.Fatal("historical ACK depended on fresh execution permission", e)
			}
		})
	}
}
func TestExecConcurrentAdmissionLimits(t *testing.T) {
	s, _, ctx, cert, c, template := execStoreFixture(t)
	var wg sync.WaitGroup
	results := make(chan error, 8)
	ids := make(chan string, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r, _, e := s.AdmitExec(ctx, "operator", execProject, c.MachineID, "same", execInput())
			results <- e
			ids <- r.ID
		}(i)
	}
	wg.Wait()
	close(results)
	close(ids)
	for e := range results {
		if e != nil {
			t.Fatal(e)
		}
	}
	first := ""
	for id := range ids {
		if first != "" && first != id {
			t.Fatal("concurrent replay invented identity")
		}
		first = id
	}
	if _, _, e := s.AdmitExec(ctx, "operator", execProject, c.MachineID, "different", execInput()); !errors.Is(e, ErrConflict) {
		t.Fatal("multiple pending in incarnation", e)
	}
	second := execStoreMachine(t, s, ctx, cert, template, "second")
	third := execStoreMachine(t, s, ctx, cert, template, "third")
	results = make(chan error, 2)
	for i, m := range []Command{second, third} {
		wg.Add(1)
		go func(i int, m Command) {
			defer wg.Done()
			_, _, e := s.AdmitExec(ctx, "operator", execProject, m.MachineID, fmt.Sprint("next", i), execInput())
			results <- e
		}(i, m)
	}
	wg.Wait()
	close(results)
	success, conflict := 0, 0
	for e := range results {
		if e == nil {
			success++
		} else if errors.Is(e, ErrConflict) {
			conflict++
		} else {
			t.Fatal(e)
		}
	}
	if success != 1 || conflict != 1 {
		t.Fatal("node capacity race", success, conflict)
	}
}
func TestExecPrivateExpiryAndHistoricalReceipt(t *testing.T) {
	s, db, ctx, cert, c, _ := execStoreFixture(t)
	record, _, e := s.AdmitExec(ctx, "operator", execProject, c.MachineID, "key", execInput())
	if e != nil {
		t.Fatal(e)
	}
	command, e := s.NextExec(ctx, cert)
	if e != nil || command == nil {
		t.Fatal(e)
	}
	// Shift the complete immutable command and database expiry consistently to
	// emulate offline retention without sleeping twenty minutes.
	command.IssuedAt = command.IssuedAt.Add(-21 * time.Minute)
	command.ExpiresAt = command.ExpiresAt.Add(-21 * time.Minute)
	hash, _ := command.SHA256()
	raw, _ := command.Canonical()
	if _, e = db.ExecContext(ctx, `UPDATE machine_execs SET issued_at=$2,expires_at=$3,private_until=$4,command_sha256=$5,command_private=$6 WHERE id=$1`, record.ID, command.IssuedAt, command.ExpiresAt, command.ExpiresAt.Add(guestexec.ResultLifetime), hash, string(raw)); e != nil {
		t.Fatal(e)
	}
	if command, e := s.NextExec(ctx, cert); e != nil || command != nil {
		t.Fatal("expired command delivered", command, e)
	}
	if count, e := s.PurgeExecPrivate(ctx, 1); e != nil || count != 1 {
		t.Fatal(count, e)
	}
	if count, e := s.PurgeExecPrivate(ctx, 1); e != nil || count != 0 {
		t.Fatal("purge not idempotent", count, e)
	}
	receipt, e := s.CompleteExec(ctx, cert, *command, execResult(*command))
	if e != nil {
		t.Fatal("late ACK denied", e)
	}
	again, e := s.CompleteExec(ctx, cert, *command, execResult(*command))
	if e != nil || !reflect.DeepEqual(receipt, again) {
		t.Fatal(again, e)
	}
	got, e := s.GetExec(ctx, "operator", execProject, c.MachineID, record.ID)
	if e != nil || got.Status != "expired" || got.Result != nil {
		t.Fatal(got, e)
	}
	var private bool
	if e = db.QueryRowContext(ctx, `SELECT command_private IS NOT NULL OR result_private IS NOT NULL FROM machine_execs WHERE id=$1`, record.ID).Scan(&private); e != nil || private {
		t.Fatal("late ACK restored private output", e)
	}
	replayed, replay, e := s.AdmitExec(ctx, "operator", execProject, c.MachineID, "key", execInput())
	if e != nil || !replay || replayed.ID != record.ID {
		t.Fatal("expired identity rerun", replayed, e)
	}
	var resultJSON []byte
	if e = db.QueryRowContext(ctx, `SELECT completion FROM machine_execs WHERE id=$1`, record.ID).Scan(&resultJSON); e != nil {
		t.Fatal(e)
	}
	if strings.Contains(string(resultJSON), "private-output") {
		t.Fatal("completion retains output")
	}
	var completion ExecCompletion
	if e = json.Unmarshal(resultJSON, &completion); e != nil || completion.ResultSHA256 == "" {
		t.Fatal(e)
	}
}
func TestExecIdentityBudgetPersistsAfterPrivatePurge(t *testing.T) {
	s, db, ctx, _, c, _ := execStoreFixture(t)
	r, _, e := s.AdmitExec(ctx, "operator", execProject, c.MachineID, "original", execInput())
	if e != nil {
		t.Fatal(e)
	}
	// Seed retired metadata only. These identities must keep consuming the hard
	// budget even though all private bytes are gone and execution has expired.
	_, e = db.ExecContext(ctx, `INSERT INTO machine_execs(id,project_id,machine_id,requester_user_id,request_key,request_sha256,node_id,start_operation_id,assignment_id,command_sha256,issued_at,expires_at,private_until,status)
 SELECT md5('exec-fixture-'||i::text),project_id,machine_id,requester_user_id,'retired-'||i::text,request_sha256,node_id,start_operation_id,assignment_id,command_sha256,issued_at-interval '1 day',expires_at-interval '1 day',private_until-interval '1 day','unknown' FROM machine_execs CROSS JOIN generate_series(1,1023) i WHERE id=$1`, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.AdmitExec(ctx, "operator", execProject, c.MachineID, "overflow", execInput()); !errors.Is(e, ErrQuotaExceeded) {
		t.Fatal("metadata budget bypassed", e)
	}
	replay, replayed, e := s.AdmitExec(ctx, "operator", execProject, c.MachineID, "original", execInput())
	if e != nil || !replayed || replay.ID != r.ID {
		t.Fatal("budget blocked exact replay", replay, e)
	}
	var count int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM machine_execs WHERE project_id=$1`, execProject).Scan(&count); e != nil || count != 1024 {
		t.Fatal(count, e)
	}
}
func TestExecAdmissionRequiresCurrentRunningProof(t *testing.T) {
	for _, reason := range []string{"observation", "receipt", "policy", "qualification"} {
		t.Run(reason, func(t *testing.T) {
			s, db, ctx, _, c, _ := execStoreFixture(t)
			var e error
			switch reason {
			case "observation":
				_, e = db.ExecContext(ctx, `UPDATE machines SET observed_at=clock_timestamp()-interval '3 minutes' WHERE id=$1`, c.MachineID)
			case "receipt":
				_, e = db.ExecContext(ctx, `DELETE FROM machine_command_receipts WHERE operation_id=$1`, c.OperationID)
			case "policy":
				_, e = db.ExecContext(ctx, `UPDATE node_artifact_policies SET revoked_at=clock_timestamp()`)
			case "qualification":
				_, e = db.ExecContext(ctx, `UPDATE nodes SET qualification_valid_until=clock_timestamp()-interval '1 second'`)
			}
			if e != nil {
				t.Fatal(e)
			}
			if _, _, e = s.AdmitExec(ctx, "operator", execProject, c.MachineID, "denied", execInput()); e == nil {
				t.Fatal("admitted without current execution authority")
			}
			var count int
			if e = db.QueryRowContext(ctx, `SELECT count(*) FROM machine_execs`).Scan(&count); e != nil || count != 0 {
				t.Fatal("denied admission persisted identity", count, e)
			}
		})
	}
}

func TestExecDeliveryRechecksAuthorityAndSkipsDeniedFirstCandidate(t *testing.T) {
	for _, reason := range []string{"requester_role", "requester_disabled", "stop"} {
		t.Run(reason, func(t *testing.T) {
			s, db, ctx, cert, first, template := execStoreFixture(t)
			second := execStoreMachine(t, s, ctx, cert, template, "second-delivery")
			if _, e := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'foreign','operator')`, execProject); e != nil {
				t.Fatal(e)
			}
			blocked, _, e := s.AdmitExec(ctx, "operator", execProject, first.MachineID, "blocked-first", execInput())
			if e != nil {
				t.Fatal(e)
			}
			switch reason {
			case "requester_role":
				_, e = db.ExecContext(ctx, `UPDATE project_memberships SET role='viewer' WHERE project_id=$1 AND user_id='operator'`, execProject)
			case "requester_disabled":
				_, e = db.ExecContext(ctx, `UPDATE auth_users SET disabled_at=clock_timestamp() WHERE id='operator'`)
			case "stop":
				_, _, e = s.Stop(ctx, "operator", execProject, first.MachineID, "stop-before-private-delivery")
			}
			if e != nil {
				t.Fatal(e)
			}
			if got, e := s.NextExec(ctx, cert); e != nil || got != nil {
				t.Fatal("private command disclosed after authority withdrawal", got, e)
			}
			allowed, _, e := s.AdmitExec(ctx, "foreign", execProject, second.MachineID, "allowed-second", execInput())
			if e != nil {
				t.Fatal(e)
			}
			got, e := s.NextExec(ctx, cert)
			if e != nil || got == nil || got.ExecID != allowed.ID || got.ExecID == blocked.ID {
				t.Fatal("denied first candidate starved eligible command", got, e)
			}
			// Delivery must not manufacture terminal state or destroy recoverable private
			// data: already-saved helper results can still arrive through CompleteExec.
			var pending bool
			if e = db.QueryRowContext(ctx, `SELECT completion IS NULL AND command_private IS NOT NULL FROM machine_execs WHERE id=$1`, blocked.ID).Scan(&pending); e != nil || !pending {
				t.Fatal("delivery denial mutated historical recovery", e)
			}
		})
	}
}
