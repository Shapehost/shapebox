package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/machines"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type stopState struct {
	Version         int                           `json:"version"`
	OperationID     string                        `json:"operation_id"`
	CommandSHA256   string                        `json:"command_sha256"`
	StopOperationID string                        `json:"stop_operation_id"`
	Status          *hostruntime.PersistentStatus `json:"status,omitempty"`
	Completion      *machines.StopCompletion      `json:"completion,omitempty"`
}

func validStopCompletion(r machines.StopCompletion, s stopState, c machines.Command) bool {
	return r.MachineID == c.MachineID && r.OperationID == s.StopOperationID && r.CreateOperationID == c.OperationID && r.NodeID == c.NodeID && r.CommandSHA256 == c.SHA256() && r.ObservedState == "stopped" && r.ReservationsHeld && !r.CompletedAt.IsZero()
}
func validStopState(s stopState, c machines.Command) bool {
	if s.Version != 1 || s.OperationID != c.OperationID || s.CommandSHA256 != c.SHA256() || !qualificationHex32.MatchString(s.StopOperationID) {
		return false
	}
	if s.Status != nil && (!s.Status.ValidObservation() || s.Status.State != "stopped" || s.Status.OperationID != c.OperationID || s.Status.CommandSHA256 != c.SHA256()) {
		return false
	}
	return s.Completion == nil || (s.Status != nil && validStopCompletion(*s.Completion, s, c))
}
func (c *Client) saveStop(s stopState) error {
	dir := filepath.Join(c.cfg.StateDirectory, "runtime-stops")
	if e := c.ensureCommandInbox(dir); e != nil {
		return e
	}
	if e := boundedStopDirectory(dir, s.OperationID); e != nil {
		return e
	}
	raw, e := json.Marshal(s)
	if e != nil || len(raw) > 65536 {
		return errors.New("invalid stop record")
	}
	f, e := os.CreateTemp(dir, ".pending-")
	if e != nil {
		return e
	}
	name := f.Name()
	defer os.Remove(name)
	if e = f.Chmod(0600); e != nil {
		f.Close()
		return e
	}
	if _, e = f.Write(raw); e != nil {
		f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = os.Rename(name, filepath.Join(dir, s.OperationID+".json")); e != nil {
		return e
	}
	return syncQualificationDir(dir)
}

// readStop reads the outbox by descriptor beneath the pinned state directory
// (SEC-86).
func (c *Client) readStop(command machines.Command) (stopState, bool, error) {
	var s stopState
	dir, e := openCommandJournal(filepath.Join(c.cfg.StateDirectory, "runtime-stops"))
	if os.IsNotExist(e) {
		return s, false, nil
	} else if e != nil {
		return s, false, e
	}
	defer dir.Close()
	if e := boundedStopDirectoryAt(dir, command.OperationID); e != nil {
		return s, false, e
	}
	raw, e := readCommandFileAt(dir, command.OperationID+".json")
	if os.IsNotExist(e) {
		return s, false, nil
	}
	if e != nil {
		return s, false, e
	}
	if decodeCommandFile(raw, &s) != nil || !validStopState(s, command) {
		return s, false, errors.New("invalid stop journal binding")
	}
	return s, true, dir.Sync()
}

// stopRuntimeLocked and stopRuntimeLockedFor require lifecycleMu (not mu).
func (c *Client) stopRuntimeLocked(ctx context.Context, command machines.Command) (hostruntime.PersistentStatus, error) {
	return c.stopRuntimeLockedFor(ctx, command, "")
}

func (c *Client) stopRuntimeLockedFor(ctx context.Context, command machines.Command, expectedStop string) (hostruntime.PersistentStatus, error) {
	var empty hostruntime.PersistentStatus
	s, exists, e := c.readStop(command)
	if e != nil {
		return empty, e
	}
	if exists && expectedStop != "" && s.StopOperationID != expectedStop {
		return empty, errors.New("desired stop operation changed")
	}
	if exists && s.Completion != nil {
		return *s.Status, nil
	}
	if !exists || s.Status == nil {
		var auth machines.StopAuthorization
		if e = c.post(ctx, "/v1/nodes/commands/authorize-stop", map[string]string{"operation_id": command.OperationID, "command_sha256": command.SHA256()}, &auth, true); e != nil {
			return empty, e
		}
		p := auth.Grant.Payload
		if (expectedStop != "" && auth.StopOperationID != expectedStop) || !qualificationHex32.MatchString(auth.StopOperationID) || (exists && s.StopOperationID != auth.StopOperationID) || p.Scope != executiongrant.StopScope || p.StopOperationID != auth.StopOperationID || p.OperationID != command.OperationID || p.CommandSHA256 != command.SHA256() || p.NodeID != command.NodeID || p.NodeGenerationSHA256 != command.NodeGeneration || p.DeleteOperationID != "" {
			return empty, errors.New("invalid stop authorization binding")
		}
		if !exists {
			s = stopState{Version: 1, OperationID: command.OperationID, CommandSHA256: command.SHA256(), StopOperationID: auth.StopOperationID}
		}
		if e = c.saveStop(s); e != nil {
			return empty, e
		}
		status, e := c.runtimeAuthorizedStop(ctx, c.cfg.HelperSocket, command, auth.Grant, s.StopOperationID)
		if e != nil {
			return empty, e
		}
		s.Status = &status
		if !validStopState(s, command) {
			return empty, errors.New("invalid helper stop proof")
		}
		if e = c.saveStop(s); e != nil {
			return empty, e
		}
	}
	if e = c.reportRuntime(ctx, *s.Status, command); e != nil {
		return *s.Status, e
	}
	var response struct {
		Receipt  machines.StopCompletion `json:"receipt"`
		Replayed bool                    `json:"replayed"`
	}
	if e = c.post(ctx, "/v1/nodes/commands/stopped", machines.StopResult{StopOperationID: s.StopOperationID, CommandSHA256: s.CommandSHA256, Status: *s.Status}, &response, true); e != nil {
		return *s.Status, e
	}
	if !validStopCompletion(response.Receipt, s, command) {
		return *s.Status, errors.New("invalid stop completion binding")
	}
	response.Receipt.CompletedAt = response.Receipt.CompletedAt.UTC()
	s.Completion = &response.Receipt
	return *s.Status, c.saveStop(s)
}

// StopRuntime performs the current control-plane stop operation using a fresh
// signed capability, retaining proof before acknowledging its completion.
func (c *Client) StopRuntime(ctx context.Context, operation string) (hostruntime.PersistentStatus, error) {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
	var empty hostruntime.PersistentStatus
	if c.lock == nil || c.cfg.HelperSocket == "" || c.runtimeAuthorizedStop == nil || !qualificationHex32.MatchString(operation) {
		return empty, errors.New("invalid authorized stop configuration")
	}
	ctx, cancel := context.WithTimeout(ctx, 140*time.Second)
	defer cancel()
	commands, receipts, e := c.readCommandInbox(filepath.Join(c.cfg.StateDirectory, "command-inbox"))
	if e != nil {
		return empty, e
	}
	command, ok := commands[operation]
	if r, received := receipts[operation]; !ok || !received || !validCommandReceipt(r, command) {
		return empty, errors.New("durably received assignment required")
	}
	return c.stopRuntimeLocked(ctx, command)
}

// A bounded scan cleans only private temporary files left by interrupted atomic
// publication. Unknown names and unsafe entries fail closed before any replay.
func boundedStopDirectory(dir, operation string) error {
	journal, e := openCommandJournal(dir)
	if e != nil {
		return e
	}
	defer journal.Close()
	return boundedStopDirectoryAt(journal, operation)
}

// boundedStopDirectoryAt is boundedStopDirectory below the outbox's
// directory descriptor (SEC-86).
func boundedStopDirectoryAt(dir *os.File, operation string) error {
	entries, e := dir.ReadDir(2049)
	if e != nil && e != io.EOF {
		return e
	}
	if len(entries) > 2048 {
		return errors.New("stop outbox exceeds bound")
	}
	count := 0
	found := false
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".pending-") {
			if _, e := readCommandFileAt(dir, name); e != nil {
				return e
			}
			if e := unlinkJournalAt(dir, name); e != nil {
				return e
			}
			continue
		}
		id := strings.TrimSuffix(name, ".json")
		if !strings.HasSuffix(name, ".json") || !qualificationHex32.MatchString(id) {
			return errors.New("unknown stop outbox entry")
		}
		if _, e := readCommandFileAt(dir, name); e != nil {
			return e
		}
		count++
		if id == operation {
			found = true
		}
	}
	if count > 1024 || (count == 1024 && !found) {
		return errors.New("stop retention required")
	}
	return dir.Sync()
}
