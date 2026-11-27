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

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/guestexec"
	"github.com/ccycv/agents-cloud/internal/guestexecjob"
)

func readFiles(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	entries, e := os.ReadDir(dir)
	if e != nil && !os.IsNotExist(e) {
		t.Fatal(e)
	}
	for _, entry := range entries {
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
	c.IssuedAt = now.Add(-time.Hour)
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
	// The unrelated, still-retained exec.
	other := c
	other.ExecID = strings.Repeat("7", 32)
	other.IssuedAt, other.ExpiresAt = now, now.Add(5*time.Minute)
	otherHash, _ := other.SHA256()
	if e = writeExclusive(dir, other.ExecID+".intent.json", guestExecIntent{Version: 2, ExecID: other.ExecID, CommandSHA256: otherHash, StartOperationID: other.StartOperationID, StartedAt: now, RetainUntil: other.ExpiresAt.Add(guestexec.ResultLifetime), RequestWindowUnix: now.Unix()}); e != nil {
		t.Fatal(e)
	}
	rh, _ := guestexec.ResultSHA256(r)
	entry := guestexec.RetirementEntry{ExecID: c.ExecID, CommandSHA256: hash, StartOperationID: c.StartOperationID, RequestWindowUnix: c.RequestWindowUnix, ExpiresAt: c.ExpiresAt, ResultSHA256: rh, Status: "completed"}
	command := guestexec.RetirementCommand{Version: 1, RetirementID: c.ExecID, OwnerOperationID: c.StartOperationID, NodeID: c.NodeID, NodeGenerationSHA256: c.NodeGenerationSHA256, Sequence: 1, RejectThroughUnix: now.Add(-30 * time.Minute).Unix(), Entries: []guestexec.RetirementEntry{entry}}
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
			if len(retained) != 1 || retained[other+".intent.json"] == nil {
				t.Fatal("retirement removed the wrong records", len(retained))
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
