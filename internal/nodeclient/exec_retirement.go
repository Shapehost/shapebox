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
	"time"
)

type RuntimeExecRetirement func(context.Context, string, guestexec.RetirementCommand, executiongrant.Grant) (guestexec.RetirementReceipt, error)

func (c *Client) SetRuntimeExecRetirement(f RuntimeExecRetirement) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.runtimeExecRetirement = f
}
func (c *Client) saveExecRetirement(r machines.ExecRetirement) error {
	if r.Command.Validate() != nil || (r.Receipt != nil && r.Receipt.ValidateFor(r.Command) != nil) {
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
	if command.Validate() != nil || command.NodeID != node {
		return errors.New("invalid exec retirement command")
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
	if h != other || accepted.Receipt == nil || accepted.Receipt.ValidateFor(command) != nil || *accepted.Receipt != *state.Receipt {
		return errors.New("invalid CP retirement acceptance")
	}
	// Receipt is durable before any local unlink. The monotonic rejection floor
	// is fsynced first; missing entries on replay can only follow this journal.
	if _, e = c.advanceExecFloor(time.Now(), command.RejectThroughUnix); e != nil {
		return e
	}
	dir := filepath.Join(c.cfg.StateDirectory, "guest-execs")
	for _, entry := range command.Entries {
		file := filepath.Join(dir, entry.ExecID+".json")
		raw, err := readExecFile(file)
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
		if e = os.Remove(file); e != nil {
			return e
		}
	}
	if e = syncQualificationDir(dir); e != nil {
		return e
	}
	var ack machines.ExecRetirement
	if e = c.execPost(ctx, "/v1/nodes/exec/retirement-ack", map[string]any{"command": command}, &ack); e != nil {
		return e
	}
	other, _ = ack.Command.SHA256()
	if other != h || !ack.Acknowledged || ack.Receipt == nil || *ack.Receipt != *state.Receipt {
		return errors.New("invalid exec retirement ACK")
	}
	if e = os.Remove(path); e != nil {
		return e
	}
	return syncQualificationDir(c.cfg.StateDirectory)
}
