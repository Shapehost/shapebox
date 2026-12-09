//go:build integration

package machines

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// SEC-58: the project methods that name a publication, snapshot or machine
// check that it belongs to the project before they read the
// idempotency record. A key the project already used for another request of
// the same action therefore cannot turn the refusal of an unknown or foreign
// id into a changed-request 409: it answers 403 like a fresh key. For an own
// id the record still decides (changed request 409, replay).
func TestKeyedProjectMethodsCheckOwnershipBeforeIdempotency(t *testing.T) {
	s, db, ctx, _, snap, p, backend := publicationRestoreFixture(t)
	// The foreign owner's project has machine and publication quota, so its
	// quota locks succeed and only the ownership check can refuse.
	if e := s.ConfigureQuota(ctx, "admin", "foreign-project", Quota{Pool: "lab", Machines: 1, VCPUs: 1, MemoryMiB: 512, DiskMiB: 512}); e != nil {
		t.Fatal(e)
	}
	if e := s.ConfigurePublicationQuota(ctx, "admin", "foreign-project", PublicationQuota{RemoteMiB: 1024, PendingLimit: 1}); e != nil {
		t.Fatal(e)
	}
	ghost := strings.Repeat("d", 32)
	const reused = "reused"
	type method struct {
		action string
		real   string // an id of "project" the method names
		call   func(actor, project, id, key string) error
	}
	methods := []method{
		{"snapshot.publication.delete", p.ID, func(actor, project, id, key string) error {
			_, _, e := s.TombstonePublication(ctx, actor, project, id, key, time.Hour)
			return e
		}},
		{"snapshot.publish.cancel", p.ID, func(actor, project, id, key string) error {
			_, _, e := s.CancelPublication(ctx, actor, project, id, key)
			return e
		}},
		{"machine.restore.publication", p.ID, func(actor, project, id, key string) error {
			_, _, e := s.RestorePublication(ctx, actor, project, id, key, backend)
			return e
		}},
		{"snapshot.publish", snap.ID, func(actor, project, id, key string) error {
			_, _, e := s.CreatePublication(ctx, actor, project, id, key, backend)
			return e
		}},
		{"machine.restore.abort", snap.SourceMachineID, func(actor, project, id, key string) error {
			_, _, e := s.AbortPublicationRestore(ctx, actor, project, id, key)
			return e
		}},
		// The machine and snapshot methods follow the same order.
		{"machine.start", snap.SourceMachineID, func(actor, project, id, key string) error {
			_, _, e := s.Start(ctx, actor, project, id, key)
			return e
		}},
		{"machine.stop", snap.SourceMachineID, func(actor, project, id, key string) error {
			_, _, e := s.Stop(ctx, actor, project, id, key)
			return e
		}},
		{"machine.delete", snap.SourceMachineID, func(actor, project, id, key string) error {
			_, _, e := s.Delete(ctx, actor, project, id, key)
			return e
		}},
		{"machine.suspend", snap.SourceMachineID, func(actor, project, id, key string) error {
			_, _, e := s.Suspend(ctx, actor, project, id, key)
			return e
		}},
		{"machine.resume", snap.SourceMachineID, func(actor, project, id, key string) error {
			_, _, e := s.Resume(ctx, actor, project, id, key)
			return e
		}},
		{"snapshot.create", snap.SourceMachineID, func(actor, project, id, key string) error {
			_, _, e := s.CreateSnapshot(ctx, actor, project, id, key)
			return e
		}},
		{"snapshot.delete", snap.ID, func(actor, project, id, key string) error {
			_, _, e := s.DeleteSnapshot(ctx, actor, project, id, key)
			return e
		}},
		{"machine.restore", snap.ID, func(actor, project, id, key string) error {
			_, _, e := s.RestoreSnapshot(ctx, actor, project, id, key)
			return e
		}},
	}
	operations := func() int {
		t.Helper()
		var n int
		if e := db.QueryRowContext(ctx, `SELECT count(*) FROM operations`).Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	// Both projects already used the key for every action, with a request no
	// call below makes.
	for _, m := range methods {
		for _, project := range []string{"project", "foreign-project"} {
			op, e := id()
			if e != nil {
				t.Fatal(e)
			}
			if _, e = db.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status) VALUES($1,$2,$3,$4,decode(repeat('b',64),'hex'),'{}','failed')`, op, project, m.action, reused); e != nil {
				t.Fatal(m.action, e)
			}
		}
	}
	before := operations()
	for _, m := range methods {
		for _, c := range []struct{ name, actor, project, id string }{
			{"project operator/own-ghost", "operator", "project", ghost},
			{"foreign owner/cross-real", "foreign", "foreign-project", m.real},
			{"foreign owner/cross-ghost", "foreign", "foreign-project", ghost},
			{"viewer/own-real", "viewer", "project", m.real},
			{"non-member/real", "foreign", "project", m.real},
		} {
			for _, key := range []string{"fresh", reused} {
				if e := m.call(c.actor, c.project, c.id, key); !errors.Is(e, ErrUnauthorized) {
					t.Errorf("%s by %s with %s key: %v, want ErrUnauthorized", m.action, c.name, key, e)
				}
			}
		}
		// An own id under the used key is a changed request.
		if e := m.call("operator", "project", m.real, reused); !errors.Is(e, ErrConflict) {
			t.Errorf("%s of an own id with the used key: %v, want ErrConflict", m.action, e)
		}
	}
	if n := operations(); n != before {
		t.Fatal("refused calls recorded operations", before, n)
	}

	// A real own request replays after the change, and its key reused for an
	// unknown id answers like an unknown id.
	tomb, replay, e := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", time.Hour)
	if e != nil || replay {
		t.Fatal("own delete", tomb, e)
	}
	if again, replay, e := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", time.Hour); e != nil || !replay || again.OperationID != tomb.OperationID {
		t.Fatal("own delete replay", again, e)
	}
	if _, _, e = s.TombstonePublication(ctx, "operator", "project", ghost, "delete", time.Hour); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("delete key reused for an unknown id", e)
	}
	if _, _, e = s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", 2*time.Hour); !errors.Is(e, ErrConflict) {
		t.Fatal("delete key reused with a changed grace", e)
	}
}

// SEC-58 for the machine routes whose idempotency record lives outside
// operations (exec, exec job, file, file transfer, terminal, desktop,
// preview): a key the project already used for its own machine, reused for
// an unknown machine or another project's real machine, answers 403 like a
// fresh key, not the changed-request 409 the stored record would give. The
// own machine under that key still replays the same request and answers 409
// for a changed one.
func TestKeyedMachineRoutesOutsideOperationsCheckOwnershipFirst(t *testing.T) {
	s, db, ctx, cert, _, template := execStoreFixture(t)
	if e := s.ConfigureQuota(ctx, "admin", "foreign-project", Quota{Pool: "lab", Machines: 2, VCPUs: 10, MemoryMiB: 10000, DiskMiB: 10000}); e != nil {
		t.Fatal(e)
	}
	p := terminalTestPrincipal(t, db, ctx, "operator")
	ghost := strings.Repeat("d", 32)
	const reused = "reused"
	type route struct {
		name, table string
		call        func(machine, key string, changed bool) (bool, error)
	}
	routes := []route{
		{"exec", "machine_execs", func(machine, key string, changed bool) (bool, error) {
			in := execInput()
			if changed {
				in.Argv = []string{"/bin/true"}
			}
			_, replay, e := s.AdmitExec(ctx, "operator", execProject, machine, key, in)
			return replay, e
		}},
		{"exec job", "machine_exec_jobs", func(machine, key string, changed bool) (bool, error) {
			in := jobInput()
			if changed {
				in.TailBytes++
			}
			_, replay, e := s.AdmitExecJob(ctx, "operator", execProject, machine, key, in)
			return replay, e
		}},
		{"file", "machine_files", func(machine, key string, changed bool) (bool, error) {
			in := fileInput()
			if changed {
				in.TimeoutMS++
			}
			_, replay, e := s.AdmitFile(ctx, "operator", execProject, machine, key, in)
			return replay, e
		}},
		{"file transfer", "file_transfers", func(machine, key string, changed bool) (bool, error) {
			in := FileTransferInput{Action: "put", Name: "large.bin", Size: 1 << 20, ContentSHA256: strings.Repeat("a", 64)}
			if changed {
				in.Size++
			}
			_, replay, e := s.CreateFileTransfer(ctx, p, execProject, machine, key, in)
			return replay, e
		}},
		{"terminal", "terminal_sessions", func(machine, key string, changed bool) (bool, error) {
			spec := terminalTestSpec()
			if changed {
				spec.Cols++
			}
			_, replay, e := s.CreateTerminal(ctx, p, execProject, machine, key, spec)
			return replay, e
		}},
		{"desktop", "desktop_sessions", func(machine, key string, changed bool) (bool, error) {
			mode := "view"
			if changed {
				mode = "control"
			}
			_, replay, e := s.CreateDesktop(ctx, p, execProject, machine, key, mode)
			return replay, e
		}},
		{"preview", "preview_routes", func(machine, key string, changed bool) (bool, error) {
			port := uint16(8080)
			if changed {
				port++
			}
			_, replay, e := s.CreatePreview(ctx, p, execProject, machine, key, port, "route.preview.test")
			return replay, e
		}},
	}
	// Each route gets its own running machine, so one route's pending or
	// active work cannot refuse another's admission. The foreign machine is
	// admitted last: it only has to exist, and its create command must not
	// be the next one the node fetches for an own machine.
	own := map[string]string{}
	for _, r := range routes {
		own[r.name] = execStoreMachine(t, s, ctx, cert, template, "own-"+r.name).MachineID
	}
	foreign, _, e := s.Create(ctx, "foreign", "foreign-project", "foreign-machine", template.ID)
	if e != nil {
		t.Fatal("foreign machine", e)
	}
	for _, r := range routes {
		mine := own[r.name]
		if replay, e := r.call(mine, reused, false); e != nil || replay {
			t.Fatalf("%s of the own machine: replay %v, %v", r.name, replay, e)
		}
		count := func() int {
			t.Helper()
			var n int
			if e := db.QueryRowContext(ctx, `SELECT count(*) FROM `+r.table).Scan(&n); e != nil {
				t.Fatal(e)
			}
			return n
		}
		before := count()
		for _, c := range []struct{ name, machine string }{{"an unknown", ghost}, {"a foreign", foreign.ID}} {
			for _, key := range []string{"fresh", reused} {
				if _, e := r.call(c.machine, key, false); !errors.Is(e, ErrUnauthorized) {
					t.Errorf("%s of %s machine with the %s key: %v, want ErrUnauthorized", r.name, c.name, key, e)
				}
			}
		}
		if n := count(); n != before {
			t.Errorf("%s: refused calls recorded rows %d -> %d", r.name, before, n)
		}
		if replay, e := r.call(mine, reused, false); e != nil || !replay {
			t.Errorf("%s replay of the own machine: replay %v, %v", r.name, replay, e)
		}
		if _, e := r.call(mine, reused, true); !errors.Is(e, ErrConflict) {
			t.Errorf("%s changed request of the own machine: %v, want ErrConflict", r.name, e)
		}
	}
}

// SEC-58 for transition preparation, whose key is the issuing admin's (not
// the project's): reusing it for an unknown machine, or for another
// project's machine from a project the admin owns, answers 403 like a fresh
// key, before the stored preparation can answer a changed-request 409.
func TestTransitionPreparationChecksMachineBeforeKey(t *testing.T) {
	s, db, ctx, _, old, p, ev, artifact := transitionPreparationFixture(t)
	if e := s.ApproveCheckpointTransitionPolicy(ctx, "admin", "lab", "policy", p); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES('foreign-project','admin','owner')`); e != nil {
		t.Fatal(e)
	}
	prep, replay, e := s.PrepareCheckpointTransition(ctx, "admin", execProject, old.MachineID, "prep", p.PolicyID, artifact, ev)
	if e != nil || replay {
		t.Fatal(prep, replay, e)
	}
	count := func() int {
		t.Helper()
		var n int
		if e := db.QueryRowContext(ctx, `SELECT count(*) FROM checkpoint_transition_preparations`).Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	before := count()
	ghost := strings.Repeat("d", 32)
	for _, c := range []struct{ name, project, machine string }{
		{"unknown machine", execProject, ghost},
		{"another project's machine", "foreign-project", old.MachineID},
	} {
		for _, key := range []string{"fresh", "prep"} {
			if _, _, e := s.PrepareCheckpointTransition(ctx, "admin", c.project, c.machine, key, p.PolicyID, artifact, ev); !errors.Is(e, ErrUnauthorized) {
				t.Errorf("%s with the %s key: %v, want ErrUnauthorized", c.name, key, e)
			}
		}
	}
	if n := count(); n != before {
		t.Errorf("refused preparations recorded rows %d -> %d", before, n)
	}
	if again, replay, e := s.PrepareCheckpointTransition(ctx, "admin", execProject, old.MachineID, "prep", p.PolicyID, artifact, ev); e != nil || !replay || again.ID != prep.ID {
		t.Errorf("own replay: %v %v %v", again.ID, replay, e)
	}
	if _, _, e := s.PrepareCheckpointTransition(ctx, "admin", execProject, old.MachineID, "prep", p.PolicyID, strings.Repeat("f", 32), ev); !errors.Is(e, ErrConflict) {
		t.Errorf("own changed request: %v, want ErrConflict", e)
	}
}

// SEC-58 for the two keyed admin routes the authorization matrix reaches only
// with a 400 (their bodies need node-pinned evidence): transition ambiguous
// and ordinary-resume recover. Each project already used the key for the
// action with a request no call below makes. Reusing it for an unknown
// machine, or for another project's machine from a project the admin owns,
// answers 403 like a fresh key, never the changed-request 409 the stored
// record gives the own machine.
func TestUnprobedKeyedAdminRoutesCheckMachineBeforeKey(t *testing.T) {
	const reused = "reused"
	ghost := strings.Repeat("d", 32)
	seed := func(t *testing.T, db *sql.DB, ctx context.Context, action string) {
		t.Helper()
		if _, e := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner'),('foreign-project','admin','owner') ON CONFLICT DO NOTHING`, execProject); e != nil {
			t.Fatal(e)
		}
		for _, project := range []string{execProject, "foreign-project"} {
			op, e := id()
			if e != nil {
				t.Fatal(e)
			}
			if _, e = db.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status) VALUES($1,$2,$3,$4,decode(repeat('b',64),'hex'),'{}','failed')`, op, project, action, reused); e != nil {
				t.Fatal(action, e)
			}
		}
	}
	check := func(t *testing.T, db *sql.DB, ctx context.Context, own string, call func(project, machine, key string) error) {
		t.Helper()
		var before, after int
		if e := db.QueryRowContext(ctx, `SELECT count(*) FROM operations`).Scan(&before); e != nil {
			t.Fatal(e)
		}
		for _, c := range []struct{ name, project, machine string }{
			{"unknown machine", execProject, ghost},
			{"another project's machine", "foreign-project", own},
		} {
			for _, key := range []string{"fresh", reused} {
				if e := call(c.project, c.machine, key); !errors.Is(e, ErrUnauthorized) {
					t.Errorf("%s with the %s key: %v, want ErrUnauthorized", c.name, key, e)
				}
			}
		}
		if e := db.QueryRowContext(ctx, `SELECT count(*) FROM operations`).Scan(&after); e != nil {
			t.Fatal(e)
		}
		if after != before {
			t.Errorf("refused calls recorded operations %d -> %d", before, after)
		}
		if e := call(execProject, own, reused); !errors.Is(e, ErrConflict) {
			t.Errorf("own machine with the used key: %v, want ErrConflict", e)
		}
	}

	t.Run("ordinary-resume recover", func(t *testing.T) {
		s, db, ctx, _, start, _ := execStoreFixture(t)
		seed(t, db, ctx, "machine.checkpoint.ordinary-resume-recovery")
		at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		p := hostruntime.PersistentOwnership{Version: 1, Scope: "persistent_linux_ownership", OperationID: strings.Repeat("a", 32), CommandSHA256: strings.Repeat("1", 64), ProfileSHA256: strings.Repeat("2", 64), RuntimeProfileSHA256: strings.Repeat("3", 64), NetworkMode: "isolated_no_nic", RuntimeUID: 200000, RuntimeGID: 200000, BootID: "00000000-0000-4000-8000-000000000000", Helper: hostruntime.ProcessIdentity{PID: 100, StartTicks: 1000}, Work: hostruntime.ObjectIdentity{Device: 1, Inode: 2}, Jail: hostruntime.ObjectIdentity{Device: 1, Inode: 3}, RootDisk: hostruntime.ObjectIdentity{Device: 1, Inode: 4}, DataDisk: hostruntime.ObjectIdentity{Device: 1, Inode: 5}, Cgroup: hostruntime.ObjectIdentity{Device: 1, Inode: 6}, Namespace: hostruntime.ObjectIdentity{Device: 1, Inode: 7}, RootSize: 4096, DataSize: 4096, PreparedAtUTC: at}
		pin, e := p.SHA256()
		if e != nil {
			t.Fatal("prepared ownership fixture", e)
		}
		in := OrdinaryResumeRecoveryAdmission{ResumeOperationID: p.OperationID, ResumeCommandSHA256: strings.Repeat("4", 64), Prepared: p, Launched: hostruntime.LaunchedOwnership{Version: 1, Scope: "persistent_linux_launch", PreparedSHA256: pin, OperationID: p.OperationID, Process: hostruntime.ProcessIdentity{PID: 200, StartTicks: 2000}, Executable: hostruntime.ObjectIdentity{Device: 1, Inode: 8}, LaunchedAt: at}, HistoricalHelperSHA256: strings.Repeat("5", 64), HistoricalProvenanceSHA256: strings.Repeat("e", 64), RecoveryHelperSHA256: strings.Repeat("f", 64)}
		check(t, db, ctx, start.MachineID, func(project, machine, key string) error {
			_, _, e := s.RequestOrdinaryResumeRecovery(ctx, "admin", project, machine, key, in)
			return e
		})
	})

	t.Run("transition ambiguous", func(t *testing.T) {
		s, db, ctx, cert, r := terminalTransitionFixture(t)
		seed(t, db, ctx, "machine.checkpoint-transition-ambiguous")
		c := r.Command
		q, _, e := s.prepareTransitionResume(ctx, cert, r.CheckpointID, c.SHA256())
		if e != nil {
			t.Fatal(e)
		}
		ev := c.CheckpointTransition.Evidence
		prep := hostruntime.TransitionResumePreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("2", 32), SourceProvenanceSHA256: ev.Source.ProvenanceSHA256, TargetProvenanceSHA256: ev.Target.ProvenanceSHA256, CurrentRootSHA256: transitionTestHash(ev.Target.Root), CurrentLaneSHA256: c.NodeGeneration, PayloadInventorySHA256: strings.Repeat("3", 64), PreparedAt: q.IssuedAt, ExpiresAt: q.ExpiresAt}
		authority := hostruntime.TransitionExecutionAuthorization{Version: 1, Execution: hostruntime.TransitionResumeExecution{Version: 1, Request: q, Preparation: prep}}
		if authority.Execution.SHA256() == "" {
			t.Fatal("execution fixture")
		}
		x := shortLaunch{r: r, execution: authority.Execution}
		x.grant.Payload.IssuedAt = q.IssuedAt.UTC()
		prepared := ambiguousPrepared(x)
		check(t, db, ctx, c.MachineID, func(project, machine, key string) error {
			_, _, e := s.RequestCheckpointTransitionAmbiguous(ctx, "admin", project, machine, key, transitionExpectedOwner(r), authority, prepared)
			return e
		})
	})
}
