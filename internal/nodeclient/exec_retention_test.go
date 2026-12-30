package nodeclient

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestexec"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestExecRetentionReceiptGateAndMonotonicFloor(t *testing.T) {
	open, dir := commandClientFixture(t, http.NotFoundHandler())
	c := open()
	defer c.Close()
	now := time.Now()
	issued := now.Add(-time.Hour)
	for i := 0; i < 1024; i++ {
		command := nodeExecCommand()
		command.ExecID = fmt.Sprintf("%032x", i)
		command.RequestWindowUnix = issued.Unix()
		command.IssuedAt = issued
		command.ExpiresAt = issued.Add(5 * time.Minute)
		result := nodeExecResult(command)
		receipt := nodeExecReceipt(command, result)
		hash, _ := command.SHA256()
		state := execState{Version: 1, ID: command.ExecID, Hash: hash, Window: issued.Unix(), ExpiresAt: command.ExpiresAt, PrivateUntil: command.ExpiresAt.Add(15 * time.Minute), Intent: true, Retired: true, Collectible: i != 0, Completion: &receipt, ResultHash: receipt.ResultSHA256}
		if e := c.saveExec(state); e != nil {
			t.Fatal(e)
		}
	}
	floor, e := c.compactExecInbox(now)
	if e != nil {
		t.Fatal(e)
	}
	records, e := c.readExecs()
	if e != nil || len(records) != 1024 {
		t.Fatal("helper retirement receipt required for deletion", len(records), e)
	}
	again, e := c.compactExecInbox(now.Add(-2 * time.Hour))
	if e != nil || again != floor {
		t.Fatal("rollback floor", again, e)
	}
	if _, e = os.Stat(filepath.Join(dir, "guest-execs", fmt.Sprintf("%032x.json", 0))); e != nil {
		t.Fatal(e)
	}
}

func TestExecPendingFloorCannotAuthorizeOrExecuteAfterClockRollback(t *testing.T) {
	command := nodeExecCommand()
	command.RequestWindowUnix = command.IssuedAt.Unix()
	hash, _ := command.SHA256()
	completions := 0
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/nodes/exec/complete" {
			t.Error("unexpected authorization or delivery", r.URL.Path)
			http.Error(w, "denied", 409)
			return
		}
		var body struct {
			Command guestexec.Command `json:"command"`
			Result  guestexec.Result  `json:"result"`
		}
		json.NewDecoder(r.Body).Decode(&body)
		if body.Result.Status != "unknown" {
			t.Error("uncertain intent lost")
		}
		completions++
		json.NewEncoder(w).Encode(nodeExecReceipt(body.Command, body.Result))
	}))
	c := open()
	defer c.Close()
	state := execState{Version: 1, Window: command.RequestWindowUnix, ID: command.ExecID, Hash: hash, ExpiresAt: command.ExpiresAt, PrivateUntil: command.ExpiresAt.Add(15 * time.Minute), Intent: true, Command: &command}
	if e := c.saveExec(state); e != nil {
		t.Fatal(e)
	}
	// Persist a future floor; real wall time remains in the command's valid window.
	if _, e := c.compactExecInbox(time.Now().Add(time.Hour)); e != nil {
		t.Fatal(e)
	}
	c.SetRuntimeExec(func(context.Context, string, guestexec.Command, executiongrant.Grant) (guestexec.Result, error) {
		t.Fatal("helper executed below durable floor")
		return guestexec.Result{}, nil
	})
	if e := c.flushExec(context.Background(), state); e != nil {
		t.Fatal(e)
	}
	if completions != 1 {
		t.Fatal(completions)
	}
	retained, e := c.readExecs()
	if e != nil || len(retained) != 1 || retained[command.ExecID].Collectible {
		t.Fatal("unknown debt collected", retained, e)
	}
}

func TestExecRetentionInterruptedWatermarkIsBoundedAndRejectsSymlink(t *testing.T) {
	open, dir := commandClientFixture(t, http.NotFoundHandler())
	c := open()
	defer c.Close()
	pending := filepath.Join(dir, "exec-retention.json.pending")
	if e := os.WriteFile(pending, []byte(`{"partial":`), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := c.compactExecInbox(time.Now()); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Stat(pending); !os.IsNotExist(e) {
		t.Fatal("pending retained", e)
	}
	foreign := filepath.Join(dir, "foreign")
	os.WriteFile(foreign, []byte("preserve"), 0600)
	if e := os.Symlink(foreign, pending); e != nil {
		t.Fatal(e)
	}
	if _, e := c.compactExecInbox(time.Now()); e == nil {
		t.Fatal("symlink accepted")
	}
	raw, _ := os.ReadFile(foreign)
	if string(raw) != "preserve" {
		t.Fatal("foreign changed")
	}
}
