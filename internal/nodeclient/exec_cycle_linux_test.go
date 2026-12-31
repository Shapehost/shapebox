//go:build linux

package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestexec"
	"golang.org/x/sys/unix"
)

func unexpectedExecRetirement(context.Context, string, guestexec.RetirementCommand, executiongrant.Grant) (guestexec.RetirementReceipt, error) {
	return guestexec.RetirementReceipt{}, errors.New("unexpected retirement")
}

func TestExecCycleContentionAndRollback(t *testing.T) {
	command := nodeExecCommand()
	command.RequestWindowUnix = command.IssuedAt.Unix()
	var polls, retirements atomic.Int32
	open, dir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/exec/retirement-next":
			retirements.Add(1)
			json.NewEncoder(w).Encode(map[string]any{"retirement": nil})
		case "/v1/nodes/exec/next":
			var next *guestexec.Command
			if polls.Add(1) == 1 {
				next = &command
			}
			json.NewEncoder(w).Encode(map[string]any{"command": next})
		default:
			t.Error("unexpected dispatch", r.URL.Path)
			http.Error(w, "unexpected", 400)
		}
	}))
	c := open()
	defer c.Close()
	c.SetRuntimeExecRetirement(unexpectedExecRetirement)
	// Simulate a durable floor from before a clock rollback.
	floor, err := c.compactExecInbox(time.Now().Add(time.Hour))
	if err != nil || floor < command.RequestWindowUnix {
		t.Fatal(floor, err)
	}
	path := filepath.Join(dir, execRetentionFile)
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	observer, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer observer.Close()
	if err := unix.Flock(int(observer.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if err := c.ReconcileExec(t.Context()); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatal("expected observer contention", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	c.RunExecWorker(ctx, cancel)
	if !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatal("worker did not cancel its retry", ctx.Err())
	}
	after, err := os.Stat(path)
	if err != nil || !os.SameFile(before, after) || polls.Load() != 0 || retirements.Load() != 0 {
		t.Fatal("contended cycle changed state or contacted the control plane", err)
	}
	if err := unix.Flock(int(observer.Fd()), unix.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	if err := c.ReconcileExec(t.Context()); err == nil || polls.Load() != 1 || retirements.Load() != 1 {
		t.Fatal("expected rejection of assigned command below the retained floor", err)
	}
	if records, err := c.readExecs(); err != nil || len(records) != 0 {
		t.Fatal("stale command entered inbox", err)
	}
	if err := c.ReconcileExec(t.Context()); err != nil || polls.Load() != 2 || retirements.Load() != 2 {
		t.Fatal("worker did not resume", err)
	}
	if got, err := c.execRejectionFloor(); err != nil || got != floor {
		t.Fatal("floor regressed after release", got, err)
	}
}

func TestExecCycleCoversRetirementDispatchAndReceipt(t *testing.T) {
	command := nodeExecCommand()
	grant := nodeExecGrant(t, command)
	result := nodeExecResult(command)
	receipt := nodeExecReceipt(command, result)
	var dir string
	ready := make(chan struct{})
	// Probe a different open file description, never convert the worker lock.
	check := func() {
		root, err := os.Open(dir)
		if err != nil {
			t.Error(err)
			return
		}
		defer root.Close()
		if err := unix.Flock(int(root.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
			t.Error("exclusive observer entered an active cycle", err)
			return
		}
		if err := unix.Flock(int(root.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != nil {
			t.Error("worker lock is not shared", err)
		}
	}
	var calls atomic.Int32
	open, state := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-ready
		check()
		calls.Add(1)
		switch r.URL.Path {
		case "/v1/nodes/exec/retirement-next":
			json.NewEncoder(w).Encode(map[string]any{"retirement": nil})
		case "/v1/nodes/exec/next":
			json.NewEncoder(w).Encode(map[string]any{"command": command})
		case "/v1/nodes/exec/authorize":
			json.NewEncoder(w).Encode(grant)
		case "/v1/nodes/exec/complete":
			json.NewEncoder(w).Encode(receipt)
		default:
			t.Error("unexpected call", r.URL.Path)
			http.Error(w, "unexpected", 400)
		}
	}))
	dir = state
	close(ready)
	c := open()
	defer c.Close()
	c.SetRuntimeExecRetirement(unexpectedExecRetirement)
	helpers := 0
	c.SetRuntimeExec(func(context.Context, string, guestexec.Command, executiongrant.Grant) (guestexec.Result, error) {
		check()
		helpers++
		return result, nil
	})
	// A failed directory fsync cannot release a command for dispatch.
	failed := errors.New("injected directory fsync failure")
	first := true
	journalSyncHook = func(f *os.File) error {
		check()
		if f.Name() == dir && first {
			first = false
			return failed
		}
		return nil
	}
	defer func() { journalSyncHook = nil }()
	if err := c.ReconcileExec(t.Context()); !errors.Is(err, failed) || calls.Load() != 1 || helpers != 0 {
		t.Fatal("failed floor fsync permitted progress", err, calls.Load(), helpers)
	}
	if err := c.ReconcileExec(t.Context()); err != nil || calls.Load() != 5 || helpers != 1 {
		t.Fatal("expected a single successful dispatch", err, calls.Load(), helpers)
	}
	journalSyncHook = nil
	records, err := c.readExecs()
	stored := records[command.ExecID]
	if err != nil || !stored.Retired || stored.Completion == nil || *stored.Completion != receipt {
		t.Fatal("missing durable completion", err)
	}
	root, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := unix.Flock(int(root.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal("cycle lock leaked", err)
	}
}

func TestExecCycleChecksRootAfterSendIntent(t *testing.T) {
	command := nodeExecCommand()
	grant := nodeExecGrant(t, command)
	open, dir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/exec/next":
			json.NewEncoder(w).Encode(map[string]any{"command": command})
		case "/v1/nodes/exec/authorize":
			json.NewEncoder(w).Encode(grant)
		default:
			t.Error("unexpected request", r.URL.Path)
			http.Error(w, "unexpected", 400)
		}
	}))
	c := open()
	defer c.Close()
	c.SetRuntimeExec(func(context.Context, string, guestexec.Command, executiongrant.Grant) (guestexec.Result, error) {
		t.Error("lost root reached helper")
		return guestexec.Result{}, errors.New("unexpected dispatch")
	})
	changed := false
	journalSyncHook = func(f *os.File) error {
		if f.Name() != filepath.Join(dir, "guest-execs") || changed {
			return nil
		}
		raw, err := readExecFileAt(f, command.ExecID+".json")
		if os.IsNotExist(err) {
			return nil
		}
		var state execState
		if err != nil || decodeCommandFile(raw, &state) != nil {
			t.Fatal("cannot read published command", err)
		}
		if !state.Intent {
			return nil
		}
		changed = true
		return os.Rename(dir, dir+".old")
	}
	defer func() { journalSyncHook = nil }()
	if err := c.ReconcileExec(t.Context()); !changed || !errors.Is(err, errUnsafeStateDirectory) {
		t.Fatal("send intent outlived its root", changed, err)
	}
}

func TestExecCycleRejectsLostOwnership(t *testing.T) {
	for _, loss := range []string{"missing-origin", "root-replaced", "lock-replaced", "linked", "nonempty", "wrong-mode", "unlocked", "downgraded"} {
		t.Run(loss, func(t *testing.T) {
			open, dir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				t.Error("contacted control plane without ownership", r.URL.Path)
				http.Error(w, "unexpected", 400)
			}))
			c := open()
			defer c.Close()
			c.SetRuntimeExecRetirement(unexpectedExecRetirement)
			lock := filepath.Join(dir, "lock")
			switch loss {
			case "missing-origin":
				c.stateRootAtOpen = nil
			case "root-replaced":
				// Move the real lock into a new directory. Its identity alone is insufficient.
				if err := os.Rename(dir, dir+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(filepath.Join(dir+".old", "lock"), lock); err != nil {
					t.Fatal(err)
				}
			case "lock-replaced":
				if err := os.Rename(lock, lock+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(lock, nil, 0600); err != nil {
					t.Fatal(err)
				}
			case "linked":
				if err := os.Link(lock, lock+".link"); err != nil {
					t.Fatal(err)
				}
			case "nonempty":
				if err := c.lock.Truncate(1); err != nil {
					t.Fatal(err)
				}
			case "wrong-mode":
				if err := c.lock.Chmod(0640); err != nil {
					t.Fatal(err)
				}
			case "unlocked":
				if err := unix.Flock(int(c.lock.Fd()), unix.LOCK_UN); err != nil {
					t.Fatal(err)
				}
			case "downgraded":
				if err := unix.Flock(int(c.lock.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != nil {
					t.Fatal(err)
				}
			}
			if err := c.ReconcileExec(t.Context()); !errors.Is(err, errUnsafeStateDirectory) {
				t.Fatal("accepted lost directory or lifetime lock", err)
			}
			if _, err := os.Lstat(filepath.Join(dir, execRetentionFile)); !os.IsNotExist(err) {
				t.Fatal("floor touched without ownership", err)
			}
		})
	}
}

func TestExecCycleRejectsReboundRootAfterRetirementPoll(t *testing.T) {
	var dir string
	ready := make(chan struct{})
	open, state := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-ready
		if r.URL.Path != "/v1/nodes/exec/retirement-next" {
			t.Error("unexpected request after replacement", r.URL.Path)
			http.Error(w, "unexpected", 400)
			return
		}
		if err := os.Rename(dir, dir+".old"); err != nil {
			t.Error(err)
		}
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Error(err)
		}
		json.NewEncoder(w).Encode(map[string]any{"retirement": nil})
	}))
	dir = state
	close(ready)
	c := open()
	defer c.Close()
	c.SetRuntimeExecRetirement(unexpectedExecRetirement)
	if err := c.ReconcileExec(t.Context()); !errors.Is(err, errUnsafeStateDirectory) {
		t.Fatal("continued after losing the locked root", err)
	}
	for _, path := range []string{dir, dir + ".old"} {
		if _, err := os.Lstat(filepath.Join(path, execRetentionFile)); !os.IsNotExist(err) {
			t.Fatal("floor touched after root replacement", err)
		}
	}
}
