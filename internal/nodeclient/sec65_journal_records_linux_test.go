//go:build linux

package nodeclient

// SEC-65: runtime hostile record cases (hostpathtest.RunRecords) for the node
// agent's private journals: checkpoint, stop, deletion, guest exec and file
// state, and qualification history. Each journal is written by the agent's
// own writer into the state directory of an opened client and read back
// through the reader the agent's reconcilers call.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ccycv/agents-cloud/internal/guestexec"
	"github.com/ccycv/agents-cloud/internal/guestfile"
	"github.com/ccycv/agents-cloud/internal/hostpath/hostpathtest"
	"github.com/ccycv/agents-cloud/internal/machines"
)

func sec65Refused(err error) bool {
	for _, want := range []error{errUnsafeStateDirectory, errUnsafeCommandInbox, errUnsafeCommandRecord, errCommandRecordBound, errUnsafeFileRecord, errFileRecordSize, errUnsafeExecRecord, errExecRecordSize, errUnsafeQualificationRecord, errUnsafeQualificationDirectory} {
		if errors.Is(err, want) {
			return true
		}
	}
	return hostpathtest.KernelRefusal(err)
}

func sec65Client(t *testing.T) *Client {
	t.Helper()
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected network request %s", r.URL.Path)
		http.Error(w, "unexpected", 500)
	}))
	c := open()
	t.Cleanup(func() { c.Close() })
	return c
}

func sec65Checkpoint(t *testing.T) hostpathtest.Record {
	c := sec65Client(t)
	command, result := nodeCheckpointFixture()
	s := checkpointState{Version: 1, Phase: "suspend", CheckpointID: command.CheckpointID, SHA256: command.SHA256(), Suspend: &command, Intent: true, SuspendResult: &result}
	if err := c.saveCheckpoint(s); err != nil {
		t.Fatal(err)
	}
	return hostpathtest.Record{Root: c.cfg.StateDirectory, Target: filepath.Join(c.cfg.StateDirectory, "checkpoints", s.key()+".json"), Nlink: true, Refused: sec65Refused, Read: func() error {
		records, err := c.readCheckpoints()
		if err == nil && !sameCheckpointJSON(records[s.key()], s) {
			return fmt.Errorf("checkpoint journal read a different state")
		}
		return err
	}}
}

func sec65Stop(t *testing.T) hostpathtest.Record {
	c := sec65Client(t)
	command := testAssignedCommand()
	s := stopState{Version: 1, OperationID: command.OperationID, CommandSHA256: command.SHA256(), StopOperationID: strings.Repeat("d", 32)}
	if err := c.saveStop(s); err != nil {
		t.Fatal(err)
	}
	return hostpathtest.Record{Root: c.cfg.StateDirectory, Target: filepath.Join(c.cfg.StateDirectory, "runtime-stops", command.OperationID+".json"), Refused: sec65Refused, Read: func() error {
		got, ok, err := c.readStop(command)
		if err == nil && (!ok || got.StopOperationID != s.StopOperationID) {
			return fmt.Errorf("stop journal read %v %+v", ok, got)
		}
		return err
	}}
}

func sec65Deletion(t *testing.T) hostpathtest.Record {
	c := sec65Client(t)
	command := testAssignedCommand()
	d := deletionState{Version: 1, OperationID: command.OperationID, CommandSHA256: command.SHA256(), DeleteOperationID: strings.Repeat("e", 32)}
	if err := c.saveDeletion(d); err != nil {
		t.Fatal(err)
	}
	return hostpathtest.Record{Root: c.cfg.StateDirectory, Target: filepath.Join(c.cfg.StateDirectory, "runtime-deletions", command.OperationID+".json"), Refused: sec65Refused, Read: func() error {
		got, err := c.readDeletions(map[string]machines.Command{command.OperationID: command})
		if err == nil && got[command.OperationID].DeleteOperationID != d.DeleteOperationID {
			return fmt.Errorf("deletion journal read %+v", got)
		}
		return err
	}}
}

func sec65Exec(t *testing.T) hostpathtest.Record {
	c := sec65Client(t)
	command := nodeExecCommand()
	receipt := nodeExecReceipt(command, nodeExecResult(command))
	hash, _ := command.SHA256()
	s := execState{Version: 1, ID: command.ExecID, Hash: hash, ExpiresAt: command.ExpiresAt, PrivateUntil: command.ExpiresAt.Add(guestexec.ResultLifetime), Intent: true, Retired: true, Completion: &receipt, ResultHash: receipt.ResultSHA256}
	if err := c.saveExec(s); err != nil {
		t.Fatal(err)
	}
	return hostpathtest.Record{Root: c.cfg.StateDirectory, Target: filepath.Join(c.cfg.StateDirectory, "guest-execs", command.ExecID+".json"), Nlink: true, Refused: sec65Refused, Read: func() error {
		got, err := c.readExecs()
		if err == nil && got[command.ExecID].Hash != hash {
			return fmt.Errorf("exec journal read %+v", got)
		}
		return err
	}}
}

func sec65File(t *testing.T) hostpathtest.Record {
	c := sec65Client(t)
	command := nodeFileCommand()
	command.Action = guestfile.ActionPut
	command.Data = []byte("non-secret fixture payload")
	command.Size = len(command.Data)
	command.ContentSHA256 = guestfile.ContentHash(command.Data)
	hash, _ := command.SHA256()
	result := nodeFileResult(command)
	s := fileState{Version: 1, ID: command.FileID, Hash: hash, ExpiresAt: command.ExpiresAt, PrivateUntil: command.PayloadExpiresAt(), Intent: true, Command: &command, Result: &result, ResultHash: fileResultHash(result)}
	if err := c.saveFile(s); err != nil {
		t.Fatal(err)
	}
	return hostpathtest.Record{Root: c.cfg.StateDirectory, Target: filepath.Join(c.cfg.StateDirectory, "guest-files", command.FileID+".json"), Nlink: true, Refused: sec65Refused, Read: func() error {
		got, err := c.readFiles(context.Background())
		if err == nil && got[command.FileID].Hash != hash {
			return fmt.Errorf("file journal read %+v", got)
		}
		return err
	}}
}

// sec65QualificationHistory archives one qualification progress and reads
// it back through the archive's replay, which accepts only the record's
// exact bytes.
func sec65QualificationHistory(t *testing.T) hostpathtest.Record {
	c := sec65Client(t)
	p := &qualificationProgress{Key: strings.Repeat("f", 32), Generation: strings.Repeat("a", 64)}
	if err := c.archiveQualification(p, "explicit_retirement"); err != nil {
		t.Fatal(err)
	}
	return hostpathtest.Record{Root: c.cfg.StateDirectory, Target: filepath.Join(c.cfg.StateDirectory, "qualification-history", p.Key+".json"), Refused: func(err error) bool {
		return sec65Refused(err) || err != nil && strings.Contains(err.Error(), "qualification history collision")
	}, Read: func() error { return c.archiveQualification(p, "explicit_retirement") }}
}

func sec65NodeReaders() []hostpathtest.Reader {
	return []hostpathtest.Reader{
		{Name: "checkpoint", Build: sec65Checkpoint},
		{Name: "stop", Build: sec65Stop},
		{Name: "deletion", Build: sec65Deletion},
		{Name: "guest-exec", Build: sec65Exec},
		{Name: "guest-file", Build: sec65File},
		{Name: "qualification-history", Build: sec65QualificationHistory},
	}
}

func TestSEC65HostileRecordsRefusedByNodeJournals(t *testing.T) {
	hostpathtest.RunRecords(t, sec65NodeReaders())
}
