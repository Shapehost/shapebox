//go:build linux

package hostruntime

// SEC-15 part 2: replay of the remaining grant kinds across a helper restart.
// The restart model is the one in grant_replay_restart_linux_test.go: the old
// manager is closed and its flock released, and the replay goes to a new
// manager that shares only the profile and workspace (with live set, it also
// holds a running session for the same start). Crash points use durableHook.

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestexec"
	"github.com/shapehost/shapebox/internal/guestexecjob"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"github.com/shapehost/shapebox/internal/guestpty"
)

func readFiles(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	entries, e := os.ReadDir(dir)
	if e != nil && !os.IsNotExist(e) {
		t.Fatal(e)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		raw, e := os.ReadFile(filepath.Join(dir, entry.Name()))
		if e != nil {
			t.Fatal(e)
		}
		out[entry.Name()] = raw
	}
	return out
}

func sameFiles(a, b map[string][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if !bytes.Equal(v, b[k]) {
			return false
		}
	}
	return true
}

// Observe and cancel grants are not one-shot by design: they never start
// anything, and each names one job that the durable start intent binds to its
// command and guest agent epoch. A replayed observe or cancel grant after a
// restart sends only a status or cancel frame for that job (cancel is
// idempotent in the guest), never a start frame, and writes no intent. A
// crash between the start intent and the start frame leaves a job the guest
// never saw: the replay answers job_not_found and still sends no start. A new
// helper without a live session refuses before any frame; an expired grant is
// refused before the journal is read.
func TestSEC15ExecJobObserveAndCancelReplayAcrossHelperRestart(t *testing.T) {
	for _, crash := range []bool{false, true} {
		t.Run(map[bool]string{false: "started", true: "crash-after-intent"}[crash], func(t *testing.T) {
			guest := &fakeJobGuest{}
			m, c, s := jobFixture(t, guest)
			start := jobGrant(t, s, guestexecjob.ActionStart, c)
			observe := jobGrant(t, s, guestexecjob.ActionObserve, c)
			cancel := jobGrant(t, s, guestexecjob.ActionCancel, c)
			if crash {
				crashed := false
				_, stop := durableTrace(t, func(op durableOp) error {
					if !crashed && op.Done && op.Kind == "dirfsync" && op.Label == "dir:guest-exec-jobs" {
						if _, e := os.Lstat(filepath.Join(m.p.Workspace, "guest-exec-jobs", c.JobID+".json")); e == nil {
							crashed = true
							return errors.New("simulated crash")
						}
					}
					return nil
				})
				if _, e := m.ExecJob(context.Background(), guestexecjob.ActionStart, c, start, s.PublicKey()); e == nil || !crashed {
					t.Fatal("crash not reported", e, crashed)
				}
				stop()
			} else {
				if o, e := m.ExecJob(context.Background(), guestexecjob.ActionStart, c, start, s.PublicKey()); e != nil || o.State != guestexecjob.StateRunning {
					t.Fatalf("start: %+v %v", o, e)
				}
				if o, e := m.ExecJob(context.Background(), guestexecjob.ActionObserve, c, observe, s.PublicKey()); e != nil || o.State != guestexecjob.StateRunning {
					t.Fatalf("observe: %+v %v", o, e)
				}
				if o, e := m.ExecJob(context.Background(), guestexecjob.ActionCancel, c, cancel, s.PublicKey()); e != nil || o.State != guestexecjob.StateCanceled || !o.CancelRequested {
					t.Fatalf("cancel: %+v %v", o, e)
				}
			}
			dir := filepath.Join(m.p.Workspace, "guest-exec-jobs")
			journal := readFiles(t, dir)
			count := func(op string) int {
				n := 0
				for _, f := range guest.ops() {
					if f == op {
						n++
					}
				}
				return n
			}
			wantStarts := map[bool]int{false: 1, true: 0}[crash]
			statuses, cancels := count("exec_job_status"), count("exec_job_cancel")

			// No live session after the restart: refused before any frame.
			socket := m.session.(*jobSession).vsock
			historical := restartedHelper(t, m, false, nil)
			frames := len(guest.ops())
			for _, g := range []struct {
				action string
				grant  executiongrant.Grant
			}{{guestexecjob.ActionObserve, observe}, {guestexecjob.ActionCancel, cancel}} {
				if _, e := historical.ExecJob(context.Background(), g.action, c, g.grant, s.PublicKey()); !errors.Is(e, ErrProfileConflict) {
					t.Fatal("historical replay", g.action, e)
				}
			}
			if len(guest.ops()) != frames {
				t.Fatal("historical replay reached the guest", guest.ops()[frames:])
			}

			// A live session to the same guest after the restart.
			next := &jobSession{persistentSession: persistentSession{vsock: socket}}
			n := restartedHelper(t, m, true, next)
			for i := 0; i < 2; i++ {
				o, e := n.ExecJob(context.Background(), guestexecjob.ActionObserve, c, observe, s.PublicKey())
				if crash && (e != nil || o.State != guestexecjob.StateUnknown || o.ErrorCode != guestexecjob.ErrorJobNotFound) {
					t.Fatalf("observe replay after crash %d: %+v %v", i, o, e)
				}
				if !crash && (e != nil || o.State != guestexecjob.StateCanceled || !o.CancelRequested || o.ValidateFor(c) != nil) {
					t.Fatalf("observe replay %d: %+v %v", i, o, e)
				}
				o, e = n.ExecJob(context.Background(), guestexecjob.ActionCancel, c, cancel, s.PublicKey())
				if crash && (e != nil || o.State != guestexecjob.StateUnknown || o.ErrorCode != guestexecjob.ErrorJobNotFound) {
					t.Fatalf("cancel replay after crash %d: %+v %v", i, o, e)
				}
				if !crash && (e != nil || o.State != guestexecjob.StateCanceled || !o.CancelRequested || o.ExitCode == nil || *o.ExitCode != -1) {
					t.Fatalf("cancel replay %d: %+v %v", i, o, e)
				}
			}
			if count("exec_job_start") != wantStarts || guest.starts != wantStarts {
				t.Fatal("observe or cancel replay sent a start", count("exec_job_start"), guest.starts)
			}
			if count("exec_job_status") != statuses+2 || count("exec_job_cancel") != cancels+2 {
				t.Fatal("replay frames", guest.ops())
			}
			if !sameFiles(journal, readFiles(t, dir)) {
				t.Fatal("replay changed the job journal")
			}

			// Expired: refused before the journal is read, no frame.
			hash, _ := c.SHA256()
			frames = len(guest.ops())
			for _, action := range []string{guestexecjob.ActionObserve, guestexecjob.ActionCancel} {
				expired, e := s.SignExecJob(executiongrant.ExecJobScope(action), hash, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, c.JobID, time.Now().UTC().Add(-executiongrant.MaxLifetime-time.Second))
				if e != nil {
					t.Fatal(e)
				}
				if o, e := n.ExecJob(context.Background(), action, c, expired, s.PublicKey()); !errors.Is(e, executiongrant.ErrInvalid) || o.State != "" {
					t.Fatal("expired", action, o, e)
				}
			}
			if len(guest.ops()) != frames {
				t.Fatal("expired grant reached the guest")
			}
		})
	}
}

// execRetirementFixture journals one retired-eligible exec (intent, result,
// terminal) and one unrelated exec that the retirement must never touch.
func execRetirementFixture(t *testing.T) (*PersistentManager, guestexec.RetirementCommand, executiongrant.Grant, *executiongrant.Signer, string) {
	t.Helper()
	m, _, c, signer := execFixture(t)
	now := time.Now().UTC()
	c.IssuedAt = now.Add(-2 * time.Hour)
	c.ExpiresAt = c.IssuedAt.Add(5 * time.Minute)
	c.RequestWindowUnix = c.IssuedAt.Unix()
	hash, _ := c.SHA256()
	dir, e := execDirectory(m.p.Workspace)
	if e != nil {
		t.Fatal(e)
	}
	in := guestExecIntent{Version: 2, ExecID: c.ExecID, CommandSHA256: hash, StartOperationID: c.StartOperationID, StartedAt: c.IssuedAt, RetainUntil: c.ExpiresAt.Add(guestexec.ResultLifetime), RequestWindowUnix: c.RequestWindowUnix}
	exit := 0
	r := guestexec.Result{Version: 1, ExecID: c.ExecID, CommandSHA256: hash, Status: "completed", RetirementVersion: 1, ExitCode: &exit, StartedAt: c.IssuedAt, CompletedAt: c.IssuedAt.Add(time.Second), Stdout: []byte("private")}
	if e = writeExclusive(dir, c.ExecID+".intent.json", in); e != nil {
		t.Fatal(e)
	}
	if e = writeExclusive(dir, c.ExecID+".result.json", r); e != nil {
		t.Fatal(e)
	}
	if e = preserveExecTerminal(dir, in); e != nil {
		t.Fatal(e)
	}
	var entry guestexec.RetirementEntry
	if e = execRead(filepath.Join(dir, c.ExecID+".terminal.json"), &entry); e != nil {
		t.Fatal(e)
	}
	// The unrelated, still-retained exec, through the real writer.
	other := c
	other.ExecID = strings.Repeat("7", 32)
	other.IssuedAt, other.ExpiresAt, other.RequestWindowUnix = now, now.Add(5*time.Minute), now.Unix()
	if _, e = m.Exec(context.Background(), other, execGrant(t, other, signer), signer.PublicKey()); e != nil {
		t.Fatal("other exec", e)
	}
	command := guestexec.RetirementCommand{Version: 1, RetirementID: strings.Repeat("4", 32), OwnerOperationID: c.StartOperationID, NodeID: c.NodeID, NodeGenerationSHA256: c.NodeGenerationSHA256, Sequence: 1, RejectThroughUnix: now.Add(-31 * time.Minute).Unix(), Entries: []guestexec.RetirementEntry{entry}}
	ch, _ := command.SHA256()
	grant, e := signer.SignExecRetirement(ch, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, command.RetirementID, now)
	if e != nil {
		t.Fatal(e)
	}
	return m, command, grant, signer, other.ExecID
}

// An exec-retirement grant names one retirement id. The pending command is
// durable before any removal, and the receipt is durable after it. A restarted
// helper answers the identical replay with the recorded receipt and removes
// nothing else; after a crash before the receipt, the replay finishes the same
// retirement once. Another retirement for the consumed entries is refused,
// and an expired grant is refused before the journal is read.
func TestSEC15ExecRetirementGrantReplayAcrossHelperRestart(t *testing.T) {
	for _, crash := range []bool{false, true} {
		t.Run(map[bool]string{false: "completed", true: "crash-before-receipt"}[crash], func(t *testing.T) {
			m, command, grant, signer, other := execRetirementFixture(t)
			dir, _ := execDirectory(m.p.Workspace)
			var first guestexec.RetirementReceipt
			if crash {
				pendings := 0
				_, stop := durableTrace(t, func(op durableOp) error {
					if !op.Done && op.Kind == "create" && op.Label == "exclusive:state.pending.json" {
						if pendings++; pendings == 2 {
							return errors.New("simulated crash")
						}
					}
					return nil
				})
				if _, e := m.RetireExec(context.Background(), command, grant, signer.PublicKey()); e == nil {
					t.Fatal("crash not reported")
				}
				stop()
				if pendings != 2 {
					t.Fatal("receipt write never reached; update the crash point", pendings)
				}
			} else {
				var e error
				if first, e = m.RetireExec(context.Background(), command, grant, signer.PublicKey()); e != nil || first.ValidateFor(command) != nil {
					t.Fatal(first, e)
				}
			}
			retained := readFiles(t, dir)
			for name := range retained {
				if !strings.HasPrefix(name, other+".") {
					t.Fatal("retirement left a retired record", name)
				}
			}
			if retained[other+".intent.json"] == nil || retained[other+".result.json"] == nil {
				t.Fatal("retirement removed an unrelated record", len(retained))
			}
			n := restartedHelper(t, m, false, nil)
			var receipt guestexec.RetirementReceipt
			for i := 0; i < 2; i++ {
				again, e := n.RetireExec(context.Background(), command, grant, signer.PublicKey())
				if e != nil || again.ValidateFor(command) != nil || (!crash && again != first) || (i == 1 && again != receipt) {
					t.Fatal("replay", i, again, e)
				}
				receipt = again
			}
			if receipt.RetiredCount != 1 {
				t.Fatal("retired count", receipt.RetiredCount)
			}
			if !sameFiles(retained, readFiles(t, dir)) {
				t.Fatal("replay removed or wrote exec records")
			}
			state := readFiles(t, filepath.Join(m.p.Workspace, "exec-retirement"))
			foreign := command
			foreign.RetirementID = strings.Repeat("8", 32)
			foreign.Sequence = 2
			foreign.RetiredBefore = receipt.RetiredCount
			fh, _ := foreign.SHA256()
			fg, e := signer.SignExecRetirement(fh, foreign.NodeID, foreign.NodeGenerationSHA256, foreign.OwnerOperationID, foreign.RetirementID, time.Now().UTC())
			if e != nil {
				t.Fatal(e)
			}
			if _, e = n.RetireExec(context.Background(), foreign, fg, signer.PublicKey()); !errors.Is(e, ErrProfileConflict) {
				t.Fatal("second retirement of consumed entries", e)
			}
			expired, e := signer.SignExecRetirement(func() string { h, _ := command.SHA256(); return h }(), command.NodeID, command.NodeGenerationSHA256, command.OwnerOperationID, command.RetirementID, time.Now().UTC().Add(-executiongrant.MaxLifetime-time.Second))
			if e != nil {
				t.Fatal(e)
			}
			if r, e := n.RetireExec(context.Background(), command, expired, signer.PublicKey()); !errors.Is(e, executiongrant.ErrInvalid) || r.RetirementID != "" {
				t.Fatal("expired retirement grant", r, e)
			}
			if !sameFiles(retained, readFiles(t, dir)) || !sameFiles(state, readFiles(t, filepath.Join(m.p.Workspace, "exec-retirement"))) {
				t.Fatal("refused retirement changed the journal")
			}
		})
	}
}

// noJournalWrites reports any create, write or rename in a trace: a replay
// answered from the journal must not write anything.
func noJournalWrites(t *testing.T, trace []string, what string) {
	t.Helper()
	for _, op := range trace {
		if strings.HasPrefix(op, "create ") || strings.HasPrefix(op, "write ") || strings.HasPrefix(op, "rename ") || strings.HasPrefix(op, "unlink ") {
			t.Fatalf("%s wrote the journal: %q", what, trace)
		}
	}
}

// A snapshot grant (create or delete) names one operation; the localhelper
// route verifies it and the fleet's paired-snapshot journal makes the
// operation one-shot. A restarted helper (a new fleet over the same
// workspace) answers an identical create replay with the recorded ready
// receipt and never clones again. A delete replay returns the recorded
// deleted receipt and removes nothing more; after a crash between the delete
// intent and the deleted record, the replay completes the same delete once.
// Another delete operation for the snapshot is refused, and a deleted
// snapshot is never recreated by a replayed create. Expiry and the generation
// binding of create are checked by the localhelper route
// (TestSEC15ConsumedGrantReplayToDifferentHelperGeneration).
func TestSEC15SnapshotGrantReplayAcrossHelperRestart(t *testing.T) {
	for _, crash := range []bool{false, true} {
		t.Run(map[bool]string{false: "completed", true: "crash-before-deleted"}[crash], func(t *testing.T) {
			dir, p, r := snapshotPairFixture(t)
			ctx := context.Background()
			workspace := filepath.Dir(dir)
			if e := snapshotWrite(dir, r.Command.SnapshotID+".intent.json", r); e != nil {
				t.Fatal(e)
			}
			if e := publishSnapshotPairWithClone(ctx, dir, p, r, snapshotCopyClone); e != nil {
				t.Fatal(e)
			}
			if e := snapshotWrite(dir, r.Command.SnapshotID+".ready.json", r); e != nil {
				t.Fatal(e)
			}
			first := &PersistentFleet{ctx: ctx, p: Profile{Workspace: workspace}}
			created, e := first.Snapshot(ctx, r.Command)
			if e != nil || created.ValidateFor(r.Command) != nil {
				t.Fatal("create", created, e)
			}
			// Restart: a new fleet over the same workspace.
			n := &PersistentFleet{ctx: ctx, p: Profile{Workspace: workspace}}
			trace, stop := durableTrace(t, nil)
			for i := 0; i < 2; i++ {
				again, e := n.Snapshot(ctx, r.Command)
				if e != nil || !sameJSON(t, created, again) {
					t.Fatal("create replay", i, again, e)
				}
			}
			stop()
			noJournalWrites(t, *trace, "create replay")

			del := r.Command
			del.Action = "delete"
			del.OperationID = strings.Repeat("e", 32)
			del.SnapshotManifestSHA256 = r.Manifest.SHA256()
			var deleted SnapshotResult
			if crash {
				crashed := false
				_, stop := durableTrace(t, func(op durableOp) error {
					if !crashed && !op.Done && op.Kind == "create" && op.Label == "exclusive:"+del.SnapshotID+".deleted.json" {
						crashed = true
						return errors.New("simulated crash")
					}
					return nil
				})
				if _, e = n.Snapshot(ctx, del); e == nil || !crashed {
					t.Fatal("crash not reported", e, crashed)
				}
				stop()
			} else if deleted, e = n.Snapshot(ctx, del); e != nil || deleted.ValidateFor(del) != nil {
				t.Fatal("delete", deleted, e)
			}
			if _, e = os.Lstat(filepath.Join(dir, r.Command.SnapshotID, "root.ext4")); !os.IsNotExist(e) {
				t.Fatal("pair not deleted", e)
			}
			m := &PersistentFleet{ctx: ctx, p: Profile{Workspace: workspace}}
			for i := 0; i < 2; i++ {
				trace, stop := durableTrace(t, nil)
				again, e := m.Snapshot(ctx, del)
				stop()
				if e != nil || again.ValidateFor(del) != nil || again.State != "deleted" || (!crash && !sameJSON(t, deleted, again)) {
					t.Fatal("delete replay", i, again, e)
				}
				if crash && i == 0 {
					want := 0
					for _, op := range *trace {
						if op == "create exclusive:"+del.SnapshotID+".deleted.json" {
							want++
						}
					}
					if want != 1 {
						t.Fatal("crashed delete not completed exactly once", *trace)
					}
					continue
				}
				noJournalWrites(t, *trace, "delete replay")
			}
			other := del
			other.OperationID = strings.Repeat("f", 32)
			if _, e = m.Snapshot(ctx, other); !errors.Is(e, ErrProfileConflict) {
				t.Fatal("another delete operation accepted", e)
			}
			if _, e = m.Snapshot(ctx, r.Command); !errors.Is(e, ErrProfileConflict) {
				t.Fatal("deleted snapshot recreated by a replayed create", e)
			}
			if _, e = os.Lstat(filepath.Join(dir, r.Command.SnapshotID, "root.ext4")); !os.IsNotExist(e) {
				t.Fatal("replay resurrected the pair", e)
			}
		})
	}
}

// Publication-restore grants (begin, write, seal) all bind one restore
// operation. A restarted helper (a new fleet and manager over the same fleet
// directory and owner workspace) answers an identical seal replay with the
// recorded prepared status and writes nothing. A replayed write grant after
// the seal is refused by the late-write fence and leaves the disks
// unchanged. After a crash between the two prepared records, the seal replay
// finishes the same seal once. Begin is resumable by design; its crash and
// reopen are covered by TestPublicationAdmissionBeginSIGKILLReopenResumeAndAbort.
func TestSEC15PublicationRestoreGrantReplayAcrossHelperRestart(t *testing.T) {
	for _, crash := range []bool{false, true} {
		t.Run(map[bool]string{false: "sealed", true: "crash-between-prepared-records"}[crash], func(t *testing.T) {
			f, m, s, a, b := importTestPair(t)
			ctx := context.Background()
			for _, w := range []struct {
				role string
				data []byte
			}{{"root", a}, {"data", b}} {
				if e := f.WritePublicationRestoreChunk(ctx, s, w.role, 0, w.data); e != nil {
					t.Fatal(e)
				}
			}
			var first PublicationImportStatus
			var e error
			if crash {
				writes := 0
				first, e = f.sealPublicationRestore(ctx, s, func(dir *os.File, name string, v any) error {
					if writes++; name == "publication-import-prepared.json" {
						return errors.New("simulated crash")
					}
					return publicationAdmissionWriteAt(dir, name, v)
				})
				if e == nil || writes != 2 {
					t.Fatal("crash not reported", e, writes)
				}
			} else if first, e = f.SealPublicationRestore(ctx, s); e != nil || first.State != "prepared" {
				t.Fatal("seal", first, e)
			}
			restarted := func() *PersistentFleet {
				return &PersistentFleet{p: f.p, dir: f.dir, limits: f.limits, managers: map[string]*PersistentManager{s.Restore.OperationID: {p: m.p}}}
			}
			disks := filepath.Join(m.p.Workspace, "persistent-disks")
			snapshot := func() map[string][]byte {
				out := map[string][]byte{}
				filepath.Walk(disks, func(path string, info os.FileInfo, err error) error {
					if err == nil && info.Mode().IsRegular() {
						raw, _ := os.ReadFile(path)
						out[path] = raw
					}
					return nil
				})
				return out
			}
			n := restarted()
			var sealed PublicationImportStatus
			for i := 0; i < 2; i++ {
				// The publication writer bypasses durableHook, so compare bytes too.
				disksBefore, workspaceBefore := snapshot(), readFiles(t, m.p.Workspace)
				trace, stop := durableTrace(t, nil)
				again, e := n.SealPublicationRestore(ctx, s)
				stop()
				if !(crash && i == 0) && (!sameFiles(disksBefore, snapshot()) || !sameFiles(workspaceBefore, readFiles(t, m.p.Workspace))) {
					t.Fatal("seal replay changed the import", i)
				}
				if e != nil || again.State != "prepared" || !again.ValidFor(s) || (!crash && !sameJSON(t, first, again)) {
					t.Fatal("seal replay", i, again, e)
				}
				if crash && i == 0 {
					sealed = again
					continue
				}
				if crash && !sameJSON(t, sealed, again) {
					t.Fatal("seal receipt not stable")
				}
				noJournalWrites(t, *trace, "seal replay")
			}
			before := snapshot()
			workspace := readFiles(t, m.p.Workspace)
			for _, w := range []struct {
				role string
				data []byte
			}{{"root", a}, {"data", b}, {"root", b}} {
				if e := restarted().WritePublicationRestoreChunk(ctx, s, w.role, 0, w.data); !errors.Is(e, ErrProfileConflict) {
					t.Fatal("write replay after seal", w.role, e)
				}
			}
			if !sameFiles(before, snapshot()) || len(before) == 0 || !sameFiles(workspace, readFiles(t, m.p.Workspace)) {
				t.Fatal("refused write replay changed the import")
			}
			// The seal replay answers from the recorded prepared status and does
			// not seal the disks again: once the restored disks change (the
			// restored machine runs), the replay still returns the same status.
			changed := 0
			for path := range before {
				if filepath.Base(path) != "root.ext4" {
					continue
				}
				changed++
				f, e := os.OpenFile(path, os.O_RDWR, 0)
				if e != nil {
					t.Fatal(e)
				}
				_, e = f.WriteAt([]byte{before[path][0] ^ 0xff}, 0)
				f.Close()
				if e != nil {
					t.Fatal(e)
				}
			}
			if changed != 1 {
				t.Fatal("restored root disk not found", changed)
			}
			want := first
			if crash {
				want = sealed
			}
			if again, e := restarted().SealPublicationRestore(ctx, s); e != nil || !sameJSON(t, want, again) {
				t.Fatal("seal replay re-sealed the changed disks", again, e)
			}
		})
	}
}

// Runtime (reboot) retirement keeps no helper memory: RetireRegisteredRoot
// reads only the policy and the root-owned recovery journal, so every call is
// a restarted helper. Crash and replay at every journal boundary (a real
// process death) is TestRebootRetirementCrashReplayAtJournalBoundaries. Here:
// an identical replay returns the recorded receipt; the same grant replayed
// after another generation change (a later reboot) or once expired is
// refused, and neither refusal changes the journal or the retained graph.
func TestSEC15RebootRetirementGrantReplayAcrossHelperRestart(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned recovery journal requires root")
	}
	input := rebootCrashFixture(t)
	observe := func(context.Context) (GenerationObservation, error) { return input.Observation, nil }
	first, e := RetireRegisteredRoot(context.Background(), input.Policy, input.Execution, observe)
	if e != nil || !first.ValidFor(input.Execution.Command, input.Execution.Graph) {
		t.Fatal("retire", e)
	}
	q := recoveryInventoryFromCommand(input.Execution.Command, input.Execution.Graph)
	journalDir := filepath.Join(input.Policy.StateDirectory, rebootRootKey(q.FleetProfile.Workspace))
	journal := readFiles(t, journalDir)
	for i := 0; i < 2; i++ {
		again, e := RetireRegisteredRoot(context.Background(), input.Policy, input.Execution, observe)
		if e != nil || !sameJSON(t, first, again) {
			t.Fatal("replay", i, e)
		}
	}
	later := input.Observation.Generation
	later.BootID = "31234567-89ab-cdef-0123-456789abcdef"
	rebooted := func(context.Context) (GenerationObservation, error) {
		return GenerationObservation{Version: 1, Scope: "generation_observation", Generation: later, SHA256: later.hash()}, nil
	}
	if r, e := RetireRegisteredRoot(context.Background(), input.Policy, input.Execution, rebooted); e == nil || r.ValidFor(input.Execution.Command, input.Execution.Graph) {
		t.Fatal("replay to another generation accepted", e)
	}
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	policy := input.Policy
	policy.PublicKey = signer.PublicKey()
	c, g := input.Execution.Command, input.Execution.Graph
	old := time.Now().UTC().Add(-time.Minute)
	expired, e := signer.SignCheckpoint(executiongrant.RebootRetirementScope, c.SHA256For(g), q.NodeID, input.Observation.SHA256, c.OperationID, old, old.Add(30*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	stale := input.Execution
	stale.Grant = expired
	if r, e := RetireRegisteredRoot(context.Background(), policy, stale, observe); e == nil || r.ValidFor(c, g) {
		t.Fatal("expired retirement grant accepted", e)
	}
	if !sameFiles(journal, readFiles(t, journalDir)) {
		t.Fatal("refused replay changed the recovery journal")
	}
	graph, e := InspectRecoveryInventory(context.Background(), q)
	if e != nil || graph.SHA256() != g.SHA256() {
		t.Fatal("retained root changed", e)
	}
}

// guestPTYBackend is the host side of a live guest whose PTY manager is the
// real guest implementation. The guest outlives a helper restart, so a
// restarted helper gets a new backend over the same PTYManager.
type guestPTYBackend struct {
	fakePersistent
	pty           *guestprotocol.PTYManager
	ready, frames int
}

func (b *guestPTYBackend) Exec(ctx context.Context, r guestprotocol.Request) (guestprotocol.Response, error) {
	out := guestprotocol.Response{Version: 1, ID: r.ID}
	switch r.Op {
	case "ready":
		b.ready++
		out.Capabilities = []string{guestpty.Capability}
		out.PTYAgentEpoch = b.pty.Epoch()
	case "pty":
		b.frames++
		result := b.pty.Handle(ctx, *r.PTY)
		out.PTY = &result
	default:
		out.Error = "unsupported_operation"
	}
	return out, nil
}

// PTY grants carry no helper journal by design: the helper keeps no terminal
// state, and every PTY request is one-shot in the guest PTY manager, which a
// helper restart does not touch. An open replays the same session (its open
// id is one-shot), and an input or resize replays the recorded result for its
// writer lease and sequence without writing again. Here the restarted helper
// forwards the identical open and input grants to the same real guest PTY
// manager: the session is the same and the input ran once. A guest agent
// restart (new agent epoch) makes the old identity unusable: the helper
// refuses at the ready exchange and never sends the PTY frame. An expired
// grant is refused before the guest is asked.
func TestSEC15PTYGrantReplayAcrossHelperRestart(t *testing.T) {
	m, _, c, s := execFixture(t)
	guest, e := guestprotocol.NewUncontainedPTYManagerForTests(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { guest.Close(context.Background()) })
	backend := &guestPTYBackend{pty: guest}
	m.session = backend
	identity := guestpty.Identity{SessionID: strings.Repeat("3", 32), OpenID: strings.Repeat("8", 32), ProjectID: c.ProjectID, MachineID: c.MachineID, AssignmentID: c.AssignmentID, StartOperationID: c.StartOperationID, StartCommandSHA256: c.StartCommandSHA256, NodeID: c.NodeID, NodeGenerationSHA256: c.NodeGenerationSHA256, MachineGeneration: c.MachineGeneration, AssignmentEpoch: c.AssignmentEpoch, AgentEpoch: guest.Epoch()}
	open := guestpty.Request{Version: 1, Op: "open", Identity: identity, Open: &guestpty.OpenSpec{Rows: 24, Cols: 80, IdleTimeoutMS: 60000, MaxLifetimeMS: 60000}}
	openGrant := ptyGrant(t, open, s)
	opened, e := m.PTY(context.Background(), open, openGrant, s.PublicKey())
	if e != nil || opened.Status != "running" || opened.WriterLease == "" {
		t.Fatalf("open: %+v %v", opened, e)
	}
	counter := filepath.Join(t.TempDir(), "counter")
	input := guestpty.Request{Version: 1, Op: "input", Identity: identity, WriterLease: opened.WriterLease, Sequence: 1, Data: []byte("printf x >> '" + counter + "'\n")}
	inputGrant := ptyGrant(t, input, s)
	typed, e := m.PTY(context.Background(), input, inputGrant, s.PublicKey())
	if e != nil || typed.Status != "running" {
		t.Fatalf("input: %+v %v", typed, e)
	}
	ran := func() string {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if raw, e := os.ReadFile(counter); e == nil && len(raw) > 0 {
				time.Sleep(200 * time.Millisecond)
				raw, _ = os.ReadFile(counter)
				return string(raw)
			}
			time.Sleep(20 * time.Millisecond)
		}
		return ""
	}
	if got := ran(); got != "x" {
		t.Fatal("input did not run once", got)
	}

	next := &guestPTYBackend{pty: guest}
	n := restartedHelper(t, m, true, next)
	for i := 0; i < 2; i++ {
		again, e := n.PTY(context.Background(), open, openGrant, s.PublicKey())
		if e != nil || again.Status != "running" || again.SessionID != opened.SessionID || again.WriterLease != opened.WriterLease {
			t.Fatalf("open replay %d: %+v %v", i, again, e)
		}
		replay, e := n.PTY(context.Background(), input, inputGrant, s.PublicKey())
		if e != nil || !sameJSON(t, typed, replay) {
			t.Fatalf("input replay %d: %+v %v", i, replay, e)
		}
	}
	time.Sleep(300 * time.Millisecond)
	if got, _ := os.ReadFile(counter); string(got) != "x" {
		t.Fatal("replayed input grant ran again", string(got))
	}
	// Another open id for the same session is refused by the guest, and the
	// refusal carries no writer lease.
	other := open
	other.Identity.OpenID = strings.Repeat("9", 32)
	if r, e := n.PTY(context.Background(), other, ptyGrant(t, other, s), s.PublicKey()); e != nil || r.Status != "rejected" || r.ErrorCode != "conflict" || r.WriterLease != "" {
		t.Fatalf("second open for the session: %+v %v", r, e)
	}

	// Expired: refused before the guest is asked.
	frames, ready := next.frames, next.ready
	h, _ := input.SHA256()
	expired, e := s.SignPTY(h, identity.NodeID, identity.NodeGenerationSHA256, identity.StartOperationID, identity.SessionID, time.Now().UTC().Add(-executiongrant.MaxLifetime-time.Second))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = n.PTY(context.Background(), input, expired, s.PublicKey()); !errors.Is(e, executiongrant.ErrInvalid) || next.frames != frames || next.ready != ready {
		t.Fatal("expired PTY grant", e, next.frames-frames, next.ready-ready)
	}

	// Guest agent restart: a new PTY manager with a new epoch.
	restartedGuest, e := guestprotocol.NewUncontainedPTYManagerForTests(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { restartedGuest.Close(context.Background()) })
	fresh := &guestPTYBackend{pty: restartedGuest}
	g := restartedHelper(t, n, true, fresh)
	for _, q := range []guestpty.Request{open, input} {
		if _, e = g.PTY(context.Background(), q, ptyGrant(t, q, s), s.PublicKey()); !errors.Is(e, ErrProfileConflict) {
			t.Fatal("replay to a restarted guest agent", q.Op, e)
		}
	}
	if fresh.frames != 0 {
		t.Fatal("replay reached the restarted guest PTY manager", fresh.frames)
	}
	if got, _ := os.ReadFile(counter); string(got) != "x" {
		t.Fatal("input ran again", string(got))
	}
}
