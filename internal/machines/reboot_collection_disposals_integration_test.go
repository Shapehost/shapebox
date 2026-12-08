//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// collectedCheckpoint is a checkpoint the control plane collected through the
// ordinary admission, grant and completion path.
type collectedCheckpoint struct {
	s        *Store
	db       *sql.DB
	ctx      context.Context
	machine  string
	id       string
	result   hostruntime.CheckpointCollectResult
	disposal *hostruntime.CheckpointResumeDisposalResult
}

// versionTwoCollectedCheckpoint retires a failed warm resume, disposes its
// copy, runs the exact retry and collects the checkpoint after that disposal
// (the same path as TestResumeDisposalHistoricalCollection).
func versionTwoCollectedCheckpoint(t *testing.T) collectedCheckpoint {
	t.Helper()
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	return versionTwoCollect(t, s, db, ctx, cert, start)
}

// versionTwoCollect runs that version 2 lineage on an existing machine.
func versionTwoCollect(t *testing.T, s *Store, db *sql.DB, ctx context.Context, cert *x509.Certificate, start Command) collectedCheckpoint {
	t.Helper()
	if _, e := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner')`, execProject); e != nil {
		t.Fatal(e)
	}
	failed, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "failed")
	cp := disposalRetireAttempt(t, s, db, ctx, cert, failed, "retire")
	retirement := *cp.ResumeRetirementReceipt
	retry, _, e := s.Resume(ctx, "operator", execProject, start.MachineID, "retry")
	if e != nil {
		t.Fatal(e)
	}
	current := *retry.ResumeCommand
	if _, e = s.AuthorizeResume(ctx, cert, cp.ID, current.SHA256()); e != nil {
		t.Fatal(e)
	}
	rc := *current.CheckpointResume
	report := runtimeReport(current, "running", true)
	shape := rc.Manifest.Resources
	report.Status.StartedAt = rc.IssuedAt
	report.Status.ProfileSHA256 = rc.ProfileSHA256
	report.Status.RuntimeProfile = &shape
	report.Status.RuntimeProfileSHA256 = shape.SHA256()
	report.Status.GuestBootID = rc.Manifest.Source.GuestBootID
	report.Status.Evidence.GuestBootID = report.Status.GuestBootID
	resumed := hostruntime.ResumeResult{Version: 1, Command: rc, Status: report.Status, Runtime: checkpoint.RuntimeIdentity{OperationID: current.OperationID, CommandSHA256: current.SHA256(), HostBootID: rc.CurrentCompatibility.HostBootID, PID: 200, StartTicks: 2, CgroupDevice: 1, CgroupInode: 2}, CompletedAt: rc.IssuedAt}
	if _, _, e = s.CompleteResume(ctx, cert, resumed); e != nil {
		t.Fatal(e)
	}
	_, successorReceipt := collectionResumeAttempt(t, s, ctx, cert, current, "successor", &resumed)
	if _, _, e = s.CompleteResume(ctx, cert, successorReceipt); e != nil {
		t.Fatal(e)
	}
	d, _, e := s.DisposeCheckpointResume(ctx, "admin", execProject, start.MachineID, "dispose", retirement.Command.OperationID)
	if e != nil {
		t.Fatal(e)
	}
	q, _, e := s.PrepareCheckpointResumeDisposal(ctx, cert, d.OperationID, d.Command.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	p := hostruntime.CheckpointResumeDisposalPreparation{Version: 1, CommandSHA256: q.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("b", 32), InventorySHA256: strings.Repeat("c", 64), PreparedAt: q.IssuedAt, ExpiresAt: q.ExpiresAt}
	if _, e = s.AuthorizeCheckpointResumeDisposal(ctx, cert, hostruntime.CheckpointResumeDisposalExecution{Command: q.Command, Preparation: p}); e != nil {
		t.Fatal(e)
	}
	dr := hostruntime.CheckpointResumeDisposalResult{Version: 1, Command: q.Command, Preparation: p, QuarantineSHA256: q.Command.Retirement.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: d.CopyDiskMiB, CompletedAt: p.PreparedAt.Add(time.Microsecond)}
	if _, _, e = s.CompleteCheckpointResumeDisposal(ctx, cert, dr); e != nil {
		t.Fatal(e)
	}
	collect, _, e := s.CollectCheckpoint(ctx, "operator", execProject, cp.ID, "collect")
	if e != nil || collect.CollectCommand == nil {
		t.Fatal("disposed collection", e)
	}
	c := *collect.CollectCommand
	if c.Version != 2 {
		t.Fatal("expected a version 2 collection")
	}
	if _, e = s.AuthorizeCheckpointCollect(ctx, cert, cp.ID, c.SHA256()); e != nil {
		t.Fatal(e)
	}
	owner := *c.Resume.Command.RetryOwnership
	identity := c.Resume.Command.ResumeIdentity()
	owner.Resume = &identity
	owner.Runtime = &c.Resume.Runtime
	owner.ResumeExit = &c.Successor.SourceExit
	owner.Phase = "retired"
	owner.Revision += 4
	now := time.Now().UTC()
	result := hostruntime.CheckpointCollectResult{Version: 1, Command: c, Collection: checkpoint.CollectionReceipt{Version: 2, Manifest: c.Target.Manifest, Ownership: owner, ResumeDisposals: c.ResumeDisposals, CollectedAt: now}, CompletedAt: now, ArtifactsRemoved: true, BackingRemoved: true}
	if _, _, e = s.CompleteCheckpointCollect(ctx, cert, result); e != nil {
		t.Fatal(e)
	}
	return collectedCheckpoint{s: s, db: db, ctx: ctx, machine: start.MachineID, id: cp.ID, result: result, disposal: &dr}
}

// versionOneCollectedCheckpoint collects a consumed checkpoint without any
// retired attempt (the unchanged version 1 path).
func versionOneCollectedCheckpoint(t *testing.T) collectedCheckpoint {
	t.Helper()
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	first, firstReceipt := collectionResumeAttempt(t, s, ctx, cert, start, "first", nil)
	if _, _, e := s.CompleteResume(ctx, cert, firstReceipt); e != nil {
		t.Fatal(e)
	}
	_, currentReceipt := collectionResumeAttempt(t, s, ctx, cert, first, "second", &firstReceipt)
	if _, _, e := s.CompleteResume(ctx, cert, currentReceipt); e != nil {
		t.Fatal(e)
	}
	id := firstReceipt.Command.Manifest.CheckpointID
	collect, _, e := s.CollectCheckpoint(ctx, "operator", execProject, id, "collect")
	if e != nil || collect.CollectCommand == nil || collect.CollectCommand.Version != 1 {
		t.Fatal("collect admission", e)
	}
	c := *collect.CollectCommand
	if _, e = s.AuthorizeCheckpointCollect(ctx, cert, id, c.SHA256()); e != nil {
		t.Fatal(e)
	}
	resumeID := c.Resume.Command.ResumeIdentity()
	now := time.Now().UTC()
	ownership := checkpoint.Ownership{Version: 1, CheckpointID: id, ManifestSHA256: c.Target.Manifest.SHA256(), Revision: 5, Phase: "retired", SourceExit: &c.Target.SourceExit, Resume: &resumeID, Runtime: &c.Resume.Runtime, ResumeExit: &c.Successor.SourceExit}
	result := hostruntime.CheckpointCollectResult{Version: 1, Command: c, Collection: checkpoint.CollectionReceipt{Version: 1, Manifest: c.Target.Manifest, Ownership: ownership, CollectedAt: now}, CompletedAt: now, ArtifactsRemoved: true, BackingRemoved: true}
	if _, _, e = s.CompleteCheckpointCollect(ctx, cert, result); e != nil {
		t.Fatal(e)
	}
	return collectedCheckpoint{s: s, db: db, ctx: ctx, machine: start.MachineID, id: id, result: result}
}

// graph returns the graph nodes the reboot inventory records for this
// collection: the completed collection record and each disposal receipt,
// with the raw digests of the executor-written records.
func (f collectedCheckpoint) graph() map[string]hostruntime.RecoveryGraphNode {
	owner := f.result.Command.DiskOwnerOperationID
	base := "fleet/" + owner + "/"
	nodes := map[string]hostruntime.RecoveryGraphNode{}
	add := func(kind, path string, v any) {
		nodes[path] = hostruntime.RecoveryGraphNode{Kind: kind, OwnerOperationID: owner, Path: path, Mode: 0600, Links: 1, ContentSHA256: rebootRecordSHA256(v)}
	}
	add("collection", base+"checkpoint-collections/"+f.id+".completed.json", f.result)
	if f.disposal != nil {
		add("result", f.disposalPath(), *f.disposal)
	}
	return nodes
}
func (f collectedCheckpoint) disposalPath() string {
	return "fleet/" + f.result.Command.DiskOwnerOperationID + "/persistent-checkpoints/" + f.disposal.Command.Retirement.Command.Resume.Identity.OperationID + ".resume-disposed.json"
}

// check runs the binding inside a transaction that tamper may change with
// triggers (and foreign keys) disabled; it is always rolled back.
func (f collectedCheckpoint) check(t *testing.T, bind func(context.Context, *sql.Tx) error, tamper ...string) error {
	t.Helper()
	tx, e := f.db.BeginTx(f.ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	if len(tamper) > 0 {
		if _, e = tx.ExecContext(f.ctx, `SET LOCAL session_replication_role=replica`); e != nil {
			t.Fatal(e)
		}
		for _, statement := range tamper {
			if _, e = tx.ExecContext(f.ctx, statement); e != nil {
				t.Fatal(statement, e)
			}
		}
	}
	return bind(f.ctx, tx)
}

func sqlJSON(t *testing.T, v any) string {
	t.Helper()
	raw, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return "'" + strings.ReplaceAll(string(raw), "'", "''") + "'::jsonb"
}

// TestRebootCollectedDisposalsBindTypedReceipts pins the control-plane side of
// a version 2 collection at reboot registration: the collection must be bound
// to the exact typed disposal receipts the control plane accepted, and the
// registered graph must retain exactly those receipts and that collection.
func TestRebootCollectedDisposalsBindTypedReceipts(t *testing.T) {
	f := versionTwoCollectedCheckpoint(t)
	bind := func(nodes map[string]hostruntime.RecoveryGraphNode) func(context.Context, *sql.Tx) error {
		return func(ctx context.Context, tx *sql.Tx) error {
			return rebootCollectedDisposalsBound(ctx, tx, f.machine, nodes)
		}
	}
	if e := f.check(t, bind(f.graph())); e != nil {
		t.Fatal("exactly bound version 2 collection refused", e)
	}
	collection := "fleet/" + f.result.Command.DiskOwnerOperationID + "/checkpoint-collections/" + f.id + ".completed.json"
	graphCases := map[string]func(map[string]hostruntime.RecoveryGraphNode){
		"graph_missing_collection": func(n map[string]hostruntime.RecoveryGraphNode) { delete(n, collection) },
		"graph_missing_disposal":   func(n map[string]hostruntime.RecoveryGraphNode) { delete(n, f.disposalPath()) },
		"graph_substituted_disposal": func(n map[string]hostruntime.RecoveryGraphNode) {
			v := n[f.disposalPath()]
			v.ContentSHA256 = strings.Repeat("0", 64)
			n[f.disposalPath()] = v
		},
		"graph_substituted_collection": func(n map[string]hostruntime.RecoveryGraphNode) {
			v := n[collection]
			v.ContentSHA256 = strings.Repeat("0", 64)
			n[collection] = v
		},
		"graph_foreign_owner": func(n map[string]hostruntime.RecoveryGraphNode) {
			v := n[f.disposalPath()]
			v.OwnerOperationID = strings.Repeat("9", 32)
			n[f.disposalPath()] = v
		},
		"graph_wrong_kind": func(n map[string]hostruntime.RecoveryGraphNode) {
			v := n[f.disposalPath()]
			v.Kind = "intent"
			n[f.disposalPath()] = v
		},
	}
	for name, change := range graphCases {
		t.Run(name, func(t *testing.T) {
			nodes := f.graph()
			change(nodes)
			if e := f.check(t, bind(nodes)); !errors.Is(e, ErrConflict) {
				t.Fatal("unbound graph accepted", e)
			}
		})
	}
	substituted := *f.disposal
	substituted.CompletedAt = substituted.CompletedAt.Add(time.Microsecond)
	if !substituted.ValidFor(substituted.Command) {
		t.Fatal("substitute must be a self-valid typed receipt")
	}
	attempt := f.disposal.Command.Retirement.Command.Resume.Identity.OperationID
	dbCases := map[string][]string{
		// Another valid receipt of the same disposal command: the collection's
		// reference names a different receipt digest.
		"db_substituted_receipt": {`UPDATE checkpoint_resume_disposals SET result=` + sqlJSON(t, substituted) + ` WHERE operation_id='` + f.disposal.Command.OperationID + `'`},
		// The disposal never completed: no typed receipt for the reference.
		"db_missing_receipt": {`UPDATE checkpoint_resume_disposals SET result=NULL,completed_at=NULL WHERE operation_id='` + f.disposal.Command.OperationID + `'`},
		// A transition predecessor disposal of the same attempt is a different
		// typed family; it may not stand in for the resume disposal receipt.
		"db_transition_predecessor": {`INSERT INTO checkpoint_transition_lifecycle(operation_id,resume_operation_id,kind,retired_resume_operation_id,issuer_id,command,result,completed_at) VALUES('` + strings.Repeat("e0", 16) + `','` + strings.Repeat("e1", 16) + `','predecessor_disposal','` + attempt + `','admin','{}','{}',clock_timestamp())`},
		// A pending predecessor disposal still holds authority over the copy.
		"db_transition_predecessor_pending": {`INSERT INTO checkpoint_transition_lifecycle(operation_id,resume_operation_id,kind,retired_resume_operation_id,issuer_id,command) VALUES('` + strings.Repeat("e0", 16) + `','` + strings.Repeat("e1", 16) + `','predecessor_disposal','` + attempt + `','admin','{}')`},
	}
	for name, statements := range dbCases {
		t.Run(name, func(t *testing.T) {
			if e := f.check(t, bind(f.graph()), statements...); !errors.Is(e, ErrConflict) {
				t.Fatal("unbound typed receipt accepted", e)
			}
		})
	}
}

// TestRebootCollectedDisposalsVersionOneUnchanged pins that a version 1
// collection is not subject to the new graph binding.
func TestRebootCollectedDisposalsVersionOneUnchanged(t *testing.T) {
	f := versionOneCollectedCheckpoint(t)
	if e := f.check(t, func(ctx context.Context, tx *sql.Tx) error {
		return rebootCollectedDisposalsBound(ctx, tx, f.machine, map[string]hostruntime.RecoveryGraphNode{})
	}); e != nil {
		t.Fatal("version 1 collection changed behaviour", e)
	}
}

// TestRebootCollectionDisposedCopiesBindTypedReceipts pins that the typed
// storage collection plan excludes a resume copy as already released only by
// that copy's exact typed disposal receipt.
func TestRebootCollectionDisposedCopiesBindTypedReceipts(t *testing.T) {
	f := versionTwoCollectedCheckpoint(t)
	bind := func(ctx context.Context, tx *sql.Tx) error {
		return rebootCollectionDisposedCopiesBound(ctx, tx, f.machine)
	}
	if e := f.check(t, bind); e != nil {
		t.Fatal("exact disposal refused", e)
	}
	foreign := *f.disposal
	foreign.ReleasedCopyDiskMiB++
	retirement := f.disposal.Command.Retirement
	stale := retirement
	stale.CompletedAt = stale.CompletedAt.Add(time.Microsecond)
	if stale.SHA256() == "" || stale.SHA256() == retirement.SHA256() {
		t.Fatal("stale retirement must be a different self-valid receipt")
	}
	var successor string
	if e := f.db.QueryRowContext(f.ctx, `SELECT suspend_receipt::text FROM machine_checkpoints WHERE machine_id=$1 AND id<>$2 AND suspend_receipt IS NOT NULL ORDER BY id LIMIT 1`, f.machine, f.id).Scan(&successor); e != nil {
		t.Fatal(e)
	}
	cases := map[string]string{
		// The result is not a valid receipt of the row's own command.
		"invalid_result": `UPDATE checkpoint_resume_disposals SET result=` + sqlJSON(t, foreign) + ` WHERE operation_id='` + f.disposal.Command.OperationID + `'`,
		// The disposal command disposes another retirement than the row's.
		"stale_retirement": `UPDATE checkpoint_resume_retirements SET result=` + sqlJSON(t, stale) + ` WHERE operation_id='` + retirement.Command.OperationID + `'`,
		// The retirement is no longer pinned to the checkpoint's manifest.
		"foreign_manifest": `UPDATE machine_checkpoints SET suspend_receipt='` + strings.ReplaceAll(successor, "'", "''") + `'::jsonb WHERE id='` + f.id + `'`,
	}
	for name, statement := range cases {
		t.Run(name, func(t *testing.T) {
			if e := f.check(t, bind, statement); !errors.Is(e, ErrConflict) {
				t.Fatal("unbound disposal excluded a copy hold", e)
			}
		})
	}
}
