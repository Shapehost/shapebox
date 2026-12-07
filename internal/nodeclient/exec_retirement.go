package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/guestexec"
	"github.com/ccycv/agents-cloud/internal/machines"
	"os"
	"path/filepath"
	"reflect"
	"time"
)

type RuntimeExecRetirement func(context.Context, string, guestexec.RetirementCommand, executiongrant.Grant) (guestexec.RetirementReceipt, error)

func (c *Client) SetRuntimeExecRetirement(f RuntimeExecRetirement) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.runtimeExecRetirement = f
}
func (c *Client) saveExecRetirement(r machines.ExecRetirement) error {
	if r.Validate() != nil {
		return errors.New("invalid exec retirement journal")
	}
	path := filepath.Join(c.cfg.StateDirectory, "exec-retirement.json")
	raw, e := json.Marshal(r)
	if e != nil {
		return e
	}
	temporary := path + ".pending"
	if _, e = readExecFile(temporary); e == nil {
		if e = os.Remove(temporary); e != nil {
			return e
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	f, e := os.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	defer os.Remove(temporary)
	if _, e = f.Write(raw); e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	if e = os.Rename(temporary, path); e != nil {
		return e
	}
	return syncQualificationDir(c.cfg.StateDirectory)
}
func (c *Client) flushExecRetirement(ctx context.Context) error {
	c.mu.Lock()
	helper, socket, node := c.runtimeExecRetirement, c.cfg.HelperSocket, c.state.NodeID
	c.mu.Unlock()
	if helper == nil {
		return nil
	} // Legacy injected runtimes do not advertise maintenance.
	path := filepath.Join(c.cfg.StateDirectory, "exec-retirement.json")
	var state machines.ExecRetirement
	raw, e := readExecFile(path)
	hadJournal := e == nil
	if os.IsNotExist(e) {
		var next struct {
			Retirement *machines.ExecRetirement `json:"retirement"`
		}
		if e = c.execPost(ctx, "/v1/nodes/exec/retirement-next", struct{}{}, &next); e != nil {
			return e
		}
		if next.Retirement == nil {
			return nil
		}
		state = *next.Retirement
		if state.Command.NodeID != node || state.Acknowledged {
			return errors.New("foreign exec retirement")
		}
		if e = c.saveExecRetirement(state); e != nil {
			return e
		}
	} else if e != nil {
		return e
	} else if decodeCommandFile(raw, &state) != nil {
		return errors.New("invalid exec retirement journal")
	}
	command := state.Command
	if state.Validate() != nil || command.NodeID != node {
		return errors.New("invalid exec retirement command")
	}
	// Recover lost original completion replies from immutable CP metadata before
	// granting deletion authority. This never replays a guest command or needs
	// expired private input/output.
	//
	// The inbox records are read below the inbox's descriptor, opened beneath
	// the pinned state directory (SEC-90); a missing inbox reads as missing
	// records, as it did by path.
	inbox, inboxErr := openCommandJournal(filepath.Join(c.cfg.StateDirectory, "guest-execs"))
	if inboxErr != nil && !os.IsNotExist(inboxErr) {
		return inboxErr
	}
	if inbox != nil {
		defer inbox.Close()
	}
	for i, entry := range command.Entries {
		raw, err := []byte(nil), inboxErr
		if inbox != nil {
			raw, err = readExecFileAt(inbox, entry.ExecID+".json")
		}
		if os.IsNotExist(err) && hadJournal && state.Receipt != nil {
			continue
		}
		if err != nil {
			return err
		}
		var local execState
		completion := state.Completions[i]
		if decodeCommandFile(raw, &local) != nil || !validExecState(local) || local.ID != entry.ExecID || local.Hash != entry.CommandSHA256 || local.Window != entry.RequestWindowUnix || !local.ExpiresAt.Equal(entry.ExpiresAt) || local.ResultHash != entry.ResultSHA256 || !validExecCompletion(completion, local) {
			return errors.New("exec retirement completion recovery binding mismatch")
		}
		if local.Completion != nil && *local.Completion != completion {
			return errors.New("exec retirement original completion changed")
		}
		local.Completion = &completion
		local.Retired = true
		local.Collectible = true
		local.Command = nil
		local.Result = nil
		if err = c.saveExec(local); err != nil {
			return err
		}
	}
	if state.Receipt == nil {
		var grant executiongrant.Grant
		if e = c.execPost(ctx, "/v1/nodes/exec/retirement-authorize", map[string]any{"command": command}, &grant); e != nil {
			return e
		}
		receipt, err := helper(ctx, socket, command, grant)
		if err != nil {
			return err
		}
		if receipt.ValidateFor(command) != nil {
			return errors.New("invalid helper retirement receipt")
		}
		state.Receipt = &receipt
		if e = c.saveExecRetirement(state); e != nil {
			return e
		}
	}
	var accepted machines.ExecRetirement
	if e = c.execPost(ctx, "/v1/nodes/exec/retirement-complete", map[string]any{"command": command, "receipt": state.Receipt}, &accepted); e != nil {
		return e
	}
	h, _ := command.SHA256()
	other, _ := accepted.Command.SHA256()
	if !sameRetirementCompletions(accepted.Completions, state.Completions) || accepted.Validate() != nil || h != other || accepted.Receipt == nil || accepted.Receipt.ValidateFor(command) != nil || *accepted.Receipt != *state.Receipt {
		return errors.New("invalid CP retirement acceptance")
	}
	// Receipt is durable before any local unlink. The monotonic rejection floor
	// is fsynced first; missing entries on replay can only follow this journal.
	if _, e = c.advanceExecFloor(time.Now(), command.RejectThroughUnix); e != nil {
		return e
	}
	if e = c.collectRetiredExecs(command.Entries); e != nil {
		return e
	}
	var ack machines.ExecRetirement
	if e = c.execPost(ctx, "/v1/nodes/exec/retirement-ack", map[string]any{"command": command}, &ack); e != nil {
		return e
	}
	other, _ = ack.Command.SHA256()
	if !sameRetirementCompletions(ack.Completions, state.Completions) || ack.Validate() != nil || other != h || !ack.Acknowledged || ack.Receipt == nil || *ack.Receipt != *state.Receipt {
		return errors.New("invalid exec retirement ACK")
	}
	if e = os.Remove(path); e != nil {
		return e
	}
	return syncQualificationDir(c.cfg.StateDirectory)
}

func sameRetirementCompletions(a, b []machines.ExecCompletion) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		x, y := a[i], b[i]
		x.ReceivedAt = x.ReceivedAt.UTC()
		y.ReceivedAt = y.ReceivedAt.UTC()
		if !reflect.DeepEqual(x, y) {
			return false
		}
	}
	return true
}

// collectRetiredExecs removes the inbox records of a retirement the CP
// accepted, each re-read and bound to its entry first, and fsyncs the
// inbox. The records are re-read and removed below the inbox's descriptor,
// opened beneath the pinned state directory, and the inbox is fsynced
// through it (SEC-90). A missing inbox fails here, as its fsync by path did.
func (c *Client) collectRetiredExecs(entries []guestexec.RetirementEntry) error {
	dir, e := openCommandJournal(filepath.Join(c.cfg.StateDirectory, "guest-execs"))
	if e != nil {
		return e
	}
	defer dir.Close()
	return collectRetiredExecsAt(dir, entries)
}

// collectRetiredExecsAt is collectRetiredExecs below the inbox's descriptor.
func collectRetiredExecsAt(dir *os.File, entries []guestexec.RetirementEntry) error {
	for _, entry := range entries {
		name := entry.ExecID + ".json"
		raw, err := readExecFileAt(dir, name)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		var s execState
		if decodeCommandFile(raw, &s) != nil || !validExecState(s) || s.ID != entry.ExecID || s.Hash != entry.CommandSHA256 || s.Window != entry.RequestWindowUnix || !s.ExpiresAt.Equal(entry.ExpiresAt) || s.ResultHash != entry.ResultSHA256 || s.Completion == nil || !validExecCompletion(*s.Completion, s) || !s.Retired || !s.Collectible {
			return errors.New("exec retirement inbox binding mismatch")
		}
		if e := unlinkJournalAt(dir, name); e != nil {
			return e
		}
	}
	return syncJournal(dir)
}
