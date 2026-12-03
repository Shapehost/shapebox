//go:build integration

package machines

import (
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/guestexec"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// Deleted owners with guest exec retention and guest file history (CKP-06
// slice D2). The retirement is driven through the real control-plane paths
// while the machine runs (NextExecRetirement, AuthorizeExecRetirement,
// CompleteExecRetirement, AckExecRetirement), then the machine is stopped and
// deleted through the D1 paths. The graph records the owner's committed
// exec-retirement state exactly as RetireExec publishes it.

type rebootDeletedFamiliesCP struct {
	*rebootDeletedCP
	retirement guestexec.RetirementCommand
	receipt    guestexec.RetirementReceipt
}

func (f *rebootDeletedFamiliesCP) statePath() string {
	return hostruntime.RebootDeletedExecRetirementPath(f.owner.OwnerOperationID)
}

func (f *rebootDeletedFamiliesCP) stateDigest() string {
	return hostruntime.RebootDeletedExecRetirementSHA256(f.retirement, f.receipt)
}

// node is an owner record node of the deleted owner.
func (f *rebootDeletedFamiliesCP) node(path, kind, digest string, inode uint64) hostruntime.RecoveryGraphNode {
	return hostruntime.RecoveryGraphNode{Kind: kind, OwnerOperationID: f.owner.OwnerOperationID, Path: path, Identity: hostruntime.ObjectIdentity{Device: 1, Inode: inode}, Mode: 0600, Links: 1, Size: 512, ContentSHA256: digest}
}

func newRebootDeletedFamiliesCP(t *testing.T, restart bool) *rebootDeletedFamiliesCP {
	t.Helper()
	out := &rebootDeletedFamiliesCP{}
	d := newRebootDeletedCPWith(t, restart, func(f *rebootDeletedCP) {
		batch := execRetirementBatch(t, f.s, f.db, f.ctx, f.cert, f.head)
		if batch.Command.OwnerOperationID != f.owner.OwnerOperationID {
			t.Fatal("retirement owner", batch.Command.OwnerOperationID)
		}
		if _, e := f.s.AuthorizeExecRetirement(f.ctx, f.cert, batch.Command); e != nil {
			t.Fatal("authorize retirement", e)
		}
		hash, _ := batch.Command.SHA256()
		receipt := guestexec.RetirementReceipt{RetiredCount: uint64(len(batch.Command.Entries)), Version: 1, RetirementID: batch.Command.RetirementID, CommandSHA256: hash, OwnerOperationID: batch.Command.OwnerOperationID, Sequence: batch.Command.Sequence, RejectThroughUnix: batch.Command.RejectThroughUnix, CompletedAt: time.Now().UTC()}
		if _, e := f.s.CompleteExecRetirement(f.ctx, f.cert, batch.Command, receipt); e != nil {
			t.Fatal("complete retirement", e)
		}
		if _, e := f.s.AckExecRetirement(f.ctx, f.cert, batch.Command); e != nil {
			t.Fatal("ack retirement", e)
		}
		out.retirement, out.receipt = batch.Command, receipt
	}, nil)
	out.rebootDeletedCP = d
	owner := d.owner.OwnerOperationID
	file := "fleet/" + owner + "/guest-files/" + strings.Repeat("3", 32)
	d.graph = d.with(func(g *hostruntime.RecoveryGraph) {
		g.Nodes = append(g.Nodes,
			out.node(out.statePath(), "result", out.stateDigest(), 150),
			out.node(file+".intent.json", "intent", strings.Repeat("1", 64), 151),
			out.node(file+".result.json", "result", strings.Repeat("2", 64), 152))
	})
	return out
}

// TestRebootRegistrationAcceptsDeletedOwnerFamilies registers a deleted owner
// whose machine ran an acknowledged exec retirement and holds closed guest
// file and file transfer rows, for a delete keyed by the owner and by a
// restart, then refuses each tampered fact on its own: the retirement row and
// the graph's committed state must be the same acknowledged batch of this
// owner on this node, and every file outcome must be closed. The untampered
// baseline registers before and after the matrix.
func TestRebootRegistrationAcceptsDeletedOwnerFamilies(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(map[bool]string{false: "head-is-owner", true: "head-is-restart"}[restart], func(t *testing.T) {
			f := newRebootDeletedFamiliesCP(t, restart)
			testDeletedOwnerFamilies(t, f)
		})
	}
}

func testDeletedOwnerFamilies(t *testing.T, f *rebootDeletedFamiliesCP) {
	s, ctx, machine, owner := f.s, f.ctx, f.machine, f.owner.OwnerOperationID
	var user string
	if e := f.db.QueryRowContext(ctx, `SELECT id FROM auth_users ORDER BY id LIMIT 1`).Scan(&user); e != nil {
		t.Fatal(e)
	}
	// Closed rows of every kind never refuse.
	closed := []string{
		fileRow("c1", machine, f.head.OperationID, user, "completed"),
		fileRow("c2", machine, f.head.OperationID, user, "rejected"),
		transferRow("c3", machine, user, "committed"),
		transferRow("c4", machine, user, "released"),
		transferRow("c5", machine, user, "canceled"),
	}
	f.tamper(t, closed...)
	baseline := strings.Repeat("2", 32)
	f.register(t, f.reg(t, baseline, f.graph))
	if c := f.closure(t, baseline); len(c.Deleted) != 1 || c.Deleted[0].Binding != f.binding() || c.Version != 1 {
		t.Fatal("deleted owner with families not registered as storage only", c)
	}
	where := ` WHERE owner_operation_id='` + owner + `'`
	stateGraph := func(change func(*hostruntime.RecoveryGraphNode)) hostruntime.RecoveryGraph {
		return f.with(func(g *hostruntime.RecoveryGraph) {
			for i, n := range g.Nodes {
				if n.Path == f.statePath() {
					change(&g.Nodes[i])
				}
			}
		})
	}
	drop := f.with(func(g *hostruntime.RecoveryGraph) {
		for i, n := range g.Nodes {
			if n.Path == f.statePath() {
				g.Nodes = append(g.Nodes[:i], g.Nodes[i+1:]...)
				return
			}
		}
	})
	extra := f.with(func(g *hostruntime.RecoveryGraph) {
		g.Nodes = append(g.Nodes, f.node("fleet/"+owner+"/exec-retirement/state.pending.json", "result", f.stateDigest(), 153))
	})
	type tamperCase struct {
		name            string
		graph           hostruntime.RecoveryGraph
		tamper, restore []string
		reason          string
	}
	retirement := RebootRefusalDeletedOwnerExecRetirement
	files := RebootRefusalDeletedOwnerFileOutcome
	cases := []tamperCase{
		{name: "retirement-unacknowledged", graph: f.graph, tamper: []string{`UPDATE exec_helper_retirements SET acknowledged=false` + where}, restore: []string{`UPDATE exec_helper_retirements SET acknowledged=true` + where}, reason: retirement},
		{name: "retirement-without-receipt", graph: f.graph, tamper: []string{`UPDATE exec_helper_retirements SET acknowledged=false,receipt=NULL` + where}, restore: []string{`UPDATE exec_helper_retirements SET receipt=` + sqlJSON(t, f.receipt) + `,acknowledged=true` + where}, reason: retirement},
		{name: "retirement-other-owner", graph: f.graph, tamper: []string{`UPDATE exec_helper_retirements SET owner_operation_id=repeat('9',32)` + where}, restore: []string{`UPDATE exec_helper_retirements SET owner_operation_id='` + owner + `' WHERE owner_operation_id=repeat('9',32)`}, reason: retirement},
		{name: "retirement-other-node", graph: f.graph, tamper: []string{`UPDATE exec_helper_retirements SET node_id='node-b'` + where}, restore: []string{`UPDATE exec_helper_retirements SET node_id='node-a'` + where}, reason: retirement},
		{name: "retirement-receipt-differs", graph: f.graph, tamper: []string{`UPDATE exec_helper_retirements SET receipt=jsonb_set(receipt,'{completed_at}','"2026-01-01T00:00:00Z"')` + where}, restore: []string{`UPDATE exec_helper_retirements SET receipt=` + sqlJSON(t, f.receipt) + where}, reason: retirement},
		{name: "retirement-command-differs", graph: f.graph, tamper: []string{`UPDATE exec_helper_retirements SET command=jsonb_set(command,'{reject_through_unix}',to_jsonb((command->>'reject_through_unix')::bigint-1))` + where}, restore: []string{`UPDATE exec_helper_retirements SET command=` + sqlJSON(t, f.retirement) + where}, reason: retirement},
		{name: "retirement-command-undecodable", graph: f.graph, tamper: []string{`UPDATE exec_helper_retirements SET command='{"sequence":"one"}'` + where}, restore: []string{`UPDATE exec_helper_retirements SET command=` + sqlJSON(t, f.retirement) + where}, reason: retirement},
		{name: "retirement-receipt-undecodable", graph: f.graph, tamper: []string{`UPDATE exec_helper_retirements SET receipt='{"sequence":"one"}'` + where}, restore: []string{`UPDATE exec_helper_retirements SET receipt=` + sqlJSON(t, f.receipt) + where}, reason: retirement},
		{name: "retirement-row-missing", graph: f.graph, tamper: []string{`CREATE TABLE d2_retirement AS SELECT * FROM exec_helper_retirements` + where, `DELETE FROM exec_helper_retirements` + where}, restore: []string{`INSERT INTO exec_helper_retirements SELECT * FROM d2_retirement`, `DROP TABLE d2_retirement`}, reason: retirement},
		{name: "state-node-missing", graph: drop, reason: retirement},
		{name: "state-digest-differs", graph: stateGraph(func(n *hostruntime.RecoveryGraphNode) { n.ContentSHA256 = strings.Repeat("e", 64) }), reason: retirement},
		{name: "state-kind-differs", graph: stateGraph(func(n *hostruntime.RecoveryGraphNode) { n.Kind = "intent" }), reason: retirement},
		{name: "state-pending-successor", graph: extra, reason: retirement},
		{name: "machine-file-pending", graph: f.graph, tamper: []string{fileRow("a1", machine, f.head.OperationID, user, "pending")}, restore: []string{`DELETE FROM machine_files WHERE id=repeat('a1',16)`}, reason: files},
		{name: "machine-file-unknown", graph: f.graph, tamper: []string{fileRow("a2", machine, f.head.OperationID, user, "unknown")}, restore: []string{`DELETE FROM machine_files WHERE id=repeat('a2',16)`}, reason: files},
		{name: "file-transfer-open", graph: f.graph, tamper: []string{transferRow("b1", machine, user, "transferring")}, restore: []string{`UPDATE file_transfers SET body=jsonb_set(body,'{phase}','"canceled"') WHERE id=repeat('b1',16)`}, reason: files},
		{name: "file-transfer-releasing", graph: f.graph, tamper: []string{transferRow("b2", machine, user, "releasing")}, restore: []string{`UPDATE file_transfers SET body=jsonb_set(body,'{phase}','"canceled"') WHERE id=repeat('b2',16)`}, reason: files},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if len(tc.tamper) > 0 {
				f.tamper(t, tc.tamper...)
				defer f.tamper(t, tc.restore...)
			}
			e := s.RegisterRebootRoot(ctx, "admin", f.reg(t, strings.Repeat("4", 32), tc.graph))
			if !errors.Is(e, ErrConflict) || deletedRefusalReason(e) != tc.reason {
				t.Fatalf("refusal %v, want %s", e, tc.reason)
			}
		})
	}
	// Every refusal above was caused by its own tamper alone.
	f.register(t, f.reg(t, strings.Repeat("5", 32), f.graph))
	// The collection admission re-runs the class and binds the same owner.
	if _, e := s.AdmitRebootCollection(ctx, "operator", execProject, machine, strings.Repeat("5", 32), "collect-d2", true); e != nil {
		t.Fatal("deleted owner with families not collectable", e)
	}
}

// fileRow inserts a machine_files row of machine with the given status (IDs
// are the two hex digits of tag repeated); a completed or rejected row
// carries its completion.
func fileRow(tag, machine, start, user, status string) string {
	completion := `NULL,NULL`
	if status == "completed" || status == "rejected" {
		completion = `repeat('a',64),'{}'::jsonb`
	}
	return `INSERT INTO machine_files(id,project_id,machine_id,requester_user_id,request_key,request_sha256,node_id,start_operation_id,assignment_id,command_sha256,issued_at,expires_at,private_until,status,result_sha256,completion) VALUES(repeat('` + tag + `',16),'` + execProject + `','` + machine + `','` + user + `','d2-` + tag + `',decode(repeat('ab',32),'hex'),'node-a','` + start + `',repeat('f',32),repeat('c',64),'2026-11-01 00:00:00+00','2026-11-01 00:04:00+00','2026-11-01 00:19:00+00','` + status + `',` + completion + `)`
}

// transferRow inserts a file_transfers row of machine in the given phase.
func transferRow(tag, machine, user, phase string) string {
	return `INSERT INTO file_transfers(id,project_id,machine_id,user_id,auth_session_id,node_id,request_key,request_sha256,body) VALUES(repeat('` + tag + `',16),'` + execProject + `','` + machine + `','` + user + `','session','node-a','d2-` + tag + `',decode(repeat('ab',32),'hex'),'{"phase":"` + phase + `"}'::jsonb)`
}

// TestRebootRegistrationDeletedOwnerWithoutRetirementRefusesStateRecord: a
// deleted machine that never ran an exec retirement has no row, so a graph
// that records an exec-retirement state for its owner refuses, and the same
// owner without that record registers.
func TestRebootRegistrationDeletedOwnerWithoutRetirementRefusesStateRecord(t *testing.T) {
	d := newRebootDeletedCP(t, false, nil)
	f := &rebootDeletedFamiliesCP{rebootDeletedCP: d}
	g := d.with(func(g *hostruntime.RecoveryGraph) {
		g.Nodes = append(g.Nodes, f.node(f.statePath(), "result", strings.Repeat("e", 64), 150))
	})
	e := d.s.RegisterRebootRoot(d.ctx, "admin", d.reg(t, strings.Repeat("4", 32), g))
	if !errors.Is(e, ErrConflict) || deletedRefusalReason(e) != RebootRefusalDeletedOwnerExecRetirement {
		t.Fatal("state record without a retirement row registered", e)
	}
	d.register(t, d.reg(t, strings.Repeat("5", 32), d.graph))
}

// Lock order (CKP-06 D2): registration reads the deleted machine FOR SHARE,
// then its exec_helper_retirements row FOR SHARE. NextExecRetirement locks the
// machine FOR UPDATE before the row; AuthorizeExecRetirement,
// CompleteExecRetirement and AckExecRetirement lock the row FOR UPDATE and
// then at most share the machine (rebootUnfenced). So a registration that
// meets either writer waits and then succeeds, and neither is aborted as a
// deadlock (SQLSTATE 40P01), which a row-first read or a machine FOR UPDATE
// lock in registration would produce.
func TestRebootRegistrationDeletedOwnerLockOrderWithRetirementWriters(t *testing.T) {
	f := newRebootDeletedFamiliesCP(t, false)
	in := f.reg(t, strings.Repeat("2", 32), f.graph)
	where := ` WHERE owner_operation_id='` + f.owner.OwnerOperationID + `'`
	for _, writer := range []struct {
		name string
		rows []string
	}{
		// NextExecRetirement: the machine, then the retirement row.
		{"next-exec-retirement", []string{
			`SELECT id FROM machines WHERE id='` + f.machine + `' FOR UPDATE`,
			`SELECT sequence FROM exec_helper_retirements` + where + ` FOR UPDATE`,
			`UPDATE exec_helper_retirements SET sequence=sequence` + where,
		}},
		// AuthorizeExecRetirement: the row, then rebootUnfenced's share lock
		// of the machine.
		{"authorize-exec-retirement", []string{
			`SELECT sequence FROM exec_helper_retirements` + where + ` FOR UPDATE`,
			`SELECT id FROM machines WHERE id='` + f.machine + `' FOR SHARE`,
		}},
		// AckExecRetirement (and its replay): the row, then its update.
		{"ack-exec-retirement", []string{
			`SELECT sequence FROM exec_helper_retirements` + where + ` FOR UPDATE`,
			`UPDATE exec_helper_retirements SET acknowledged=true` + where,
		}},
	} {
		t.Run(writer.name, func(t *testing.T) {
			tx, e := f.db.BeginTx(f.ctx, nil)
			if e != nil {
				t.Fatal(e)
			}
			defer tx.Rollback()
			if _, e = tx.ExecContext(f.ctx, writer.rows[0]); e != nil {
				t.Fatal(e)
			}
			done := make(chan error, 1)
			go func() {
				reg, e := f.db.BeginTx(f.ctx, nil)
				if e != nil {
					done <- e
					return
				}
				defer reg.Rollback()
				_, e = validateRebootOwnership(f.ctx, reg, in.Registration, in.Graph)
				done <- e
			}()
			select {
			case e = <-done:
				t.Fatal("registration did not wait for the retirement writer", e)
			case <-time.After(750 * time.Millisecond):
			}
			for _, q := range writer.rows[1:] {
				if _, e = tx.ExecContext(f.ctx, q); e != nil {
					t.Fatal("writer", q, e)
				}
			}
			if e = tx.Commit(); e != nil {
				t.Fatal(e)
			}
			select {
			case e = <-done:
				if e != nil {
					t.Fatal("registration refused after the writer", e)
				}
			case <-time.After(30 * time.Second):
				t.Fatal("registration never finished")
			}
		})
	}
}

// TestRebootRegistrationDeletedOwnerContentionWithRetirementReplays runs
// registrations concurrently with the real retirement replays a node agent
// may still deliver for a deleted machine (CompleteExecRetirement and
// AckExecRetirement of the acknowledged batch). None deadlocks, every
// registration validates, and every replay succeeds.
func TestRebootRegistrationDeletedOwnerContentionWithRetirementReplays(t *testing.T) {
	f := newRebootDeletedFamiliesCP(t, false)
	in := f.reg(t, strings.Repeat("2", 32), f.graph)
	const rounds = 10
	errs := make(chan error, 3*rounds)
	validate := func() error {
		tx, e := f.db.BeginTx(f.ctx, &sql.TxOptions{})
		if e != nil {
			return e
		}
		defer tx.Rollback()
		_, e = validateRebootOwnership(f.ctx, tx, in.Registration, in.Graph)
		if e == nil {
			// Hold the share locks briefly so the replays meet them.
			time.Sleep(5 * time.Millisecond)
		}
		return e
	}
	for i := 0; i < rounds; i++ {
		go func() { errs <- validate() }()
		go func() {
			_, e := f.s.CompleteExecRetirement(f.ctx, f.cert, f.retirement, f.receipt)
			errs <- e
		}()
		go func() {
			_, e := f.s.AckExecRetirement(f.ctx, f.cert, f.retirement)
			errs <- e
		}()
	}
	for i := 0; i < 3*rounds; i++ {
		if e := <-errs; e != nil {
			t.Fatal("contention", e)
		}
	}
}
