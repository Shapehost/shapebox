package nodeclient

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestExecRetentionReceiptGateAndMonotonicFloor(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	c := &Client{cfg: Config{StateDirectory: dir}}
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
	if e != nil || len(records) != 1 {
		t.Fatal("unresolved receipt must remain", len(records), e)
	}
	again, e := c.compactExecInbox(now.Add(-2 * time.Hour))
	if e != nil || again != floor {
		t.Fatal("rollback floor", again, e)
	}
	if _, e = os.Stat(filepath.Join(dir, "guest-execs", fmt.Sprintf("%032x.json", 0))); e != nil {
		t.Fatal(e)
	}
}
