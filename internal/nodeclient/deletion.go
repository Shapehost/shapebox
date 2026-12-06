package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/machines"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

type RuntimeDelete func(context.Context, string, machines.Command, executiongrant.Grant, string) (hostruntime.DeleteReceipt, error)

func (c *Client) SetRuntimeDelete(f RuntimeDelete) {
	c.setLifecycleHook(func() { c.runtimeDelete = f })
}

type deletionState struct {
	Version           int                          `json:"version"`
	OperationID       string                       `json:"operation_id"`
	CommandSHA256     string                       `json:"command_sha256"`
	DeleteOperationID string                       `json:"delete_operation_id"`
	Receipt           *hostruntime.DeleteReceipt   `json:"receipt,omitempty"`
	Completion        *machines.DeletionCompletion `json:"completion,omitempty"`
}

func validDeletionCompletion(r machines.DeletionCompletion, s deletionState, c machines.Command) bool {
	return r.MachineID == c.MachineID && r.NodeID == c.NodeID && r.OperationID == s.DeleteOperationID && r.CreateOperationID == c.OperationID && r.CommandSHA256 == c.SHA256() && r.ObservedState == "deleted" && r.ResourcesReleased && !r.CompletedAt.IsZero()
}
func validDeletionState(s deletionState, c machines.Command) bool {
	if s.Version != 1 || s.OperationID != c.OperationID || s.CommandSHA256 != c.SHA256() || !qualificationHex32.MatchString(s.DeleteOperationID) {
		return false
	}
	if s.Receipt != nil && (!s.Receipt.Valid() || s.Receipt.OriginalOperationID != s.OperationID || s.Receipt.CommandSHA256 != s.CommandSHA256 || s.Receipt.DeleteOperationID != s.DeleteOperationID) {
		return false
	}
	return s.Completion == nil || (s.Receipt != nil && validDeletionCompletion(*s.Completion, s, c))
}
func (c *Client) readDeletions(commands map[string]machines.Command) (map[string]deletionState, error) {
	out := map[string]deletionState{}
	// The outbox is read by descriptor beneath the pinned state directory
	// (SEC-86).
	dir, e := openCommandJournal(filepath.Join(c.cfg.StateDirectory, "runtime-deletions"))
	if os.IsNotExist(e) {
		return out, nil
	} else if e != nil {
		return nil, e
	}
	defer dir.Close()
	entries, e := dir.ReadDir(-1)
	if e != nil {
		return nil, e
	}
	slices.SortFunc(entries, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	if len(entries) > 2048 {
		return nil, errors.New("deletion outbox exceeds bound")
	}
	for _, entry := range entries {
		name := entry.Name()
		raw, e := readCommandFileAt(dir, name)
		if e != nil {
			return nil, e
		}
		if strings.HasPrefix(name, ".pending-") {
			if e = unlinkJournalAt(dir, name); e != nil {
				return nil, e
			}
			continue
		}
		id := strings.TrimSuffix(name, ".json")
		command, ok := commands[id]
		var s deletionState
		if !strings.HasSuffix(name, ".json") || !qualificationHex32.MatchString(id) || !ok || decodeCommandFile(raw, &s) != nil || !validDeletionState(s, command) {
			return nil, errors.New("invalid deletion outbox record")
		}
		out[id] = s
	}
	if len(out) > 1024 {
		return nil, errors.New("deletion retention required")
	}
	return out, dir.Sync()
}
func (c *Client) saveDeletion(s deletionState) error {
	dir := filepath.Join(c.cfg.StateDirectory, "runtime-deletions")
	if e := c.ensureCommandInbox(dir); e != nil {
		return e
	}
	raw, e := json.Marshal(s)
	if e != nil || len(raw) > 65536 {
		return errors.New("invalid deletion record size")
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
func (c *Client) deleteAuthorization(ctx context.Context, command machines.Command) (machines.DeleteAuthorization, error) {
	var a machines.DeleteAuthorization
	e := c.post(ctx, "/v1/nodes/commands/authorize-delete", map[string]string{"operation_id": command.OperationID, "command_sha256": command.SHA256()}, &a, true)
	if e != nil {
		return a, e
	}
	p := a.Grant.Payload
	if !qualificationHex32.MatchString(a.DeleteOperationID) || p.Scope != executiongrant.DeleteScope || p.DeleteOperationID != a.DeleteOperationID || p.OperationID != command.OperationID || p.CommandSHA256 != command.SHA256() || p.NodeID != command.NodeID || p.NodeGenerationSHA256 != command.NodeGeneration {
		return a, errors.New("invalid deletion authorization binding")
	}
	return a, nil
}
func (c *Client) flushDeletion(ctx context.Context, s deletionState, command machines.Command) (deletionState, error) {
	if s.Completion != nil {
		return s, nil
	}
	if s.Receipt == nil {
		if c.runtimeDelete == nil {
			return s, errors.New("runtime deletion helper unavailable")
		}
		a, e := c.deleteAuthorization(ctx, command)
		if e != nil {
			return s, e
		}
		if a.DeleteOperationID != s.DeleteOperationID {
			return s, errors.New("deletion operation changed")
		}
		// Re-publish the intent before calling the destructive helper. A lost helper
		// response is recovered using its exact tombstone and a fresh signed grant.
		if e = c.saveDeletion(s); e != nil {
			return s, e
		}
		receipt, e := c.runtimeDelete(ctx, c.cfg.HelperSocket, command, a.Grant, s.DeleteOperationID)
		if e != nil {
			return s, e
		}
		s.Receipt = &receipt
		if !validDeletionState(s, command) {
			return s, errors.New("invalid helper deletion receipt")
		}
	}
	// No completion request may precede durable publication of the root receipt.
	if e := c.saveDeletion(s); e != nil {
		return s, e
	}
	var response struct {
		Receipt  machines.DeletionCompletion `json:"receipt"`
		Replayed bool                        `json:"replayed"`
	}
	if e := c.post(ctx, "/v1/nodes/commands/deleted", map[string]any{"receipt": s.Receipt}, &response, true); e != nil {
		return s, e
	}
	if !validDeletionCompletion(response.Receipt, s, command) {
		return s, errors.New("invalid deletion completion receipt")
	}
	response.Receipt.CompletedAt = response.Receipt.CompletedAt.UTC()
	s.Completion = &response.Receipt
	return s, c.saveDeletion(s)
}
func (c *Client) DeleteRuntime(ctx context.Context, operation string) (machines.DeletionCompletion, error) {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
	var empty machines.DeletionCompletion
	if c.lock == nil || c.cfg.HelperSocket == "" || !qualificationHex32.MatchString(operation) {
		return empty, errors.New("invalid deletion configuration")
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
	records, e := c.readDeletions(commands)
	if e != nil {
		return empty, e
	}
	s, exists := records[operation]
	if !exists {
		if len(records) >= 1024 {
			return empty, errors.New("deletion retention required")
		}
		a, e := c.deleteAuthorization(ctx, command)
		if e != nil {
			return empty, e
		}
		s = deletionState{Version: 1, OperationID: operation, CommandSHA256: command.SHA256(), DeleteOperationID: a.DeleteOperationID}
		if e = c.saveDeletion(s); e != nil {
			return empty, e
		}
	}
	s, e = c.flushDeletion(ctx, s, command)
	if e != nil {
		return empty, e
	}
	return *s.Completion, nil
}
func (c *Client) drainDeletions(ctx context.Context, commands map[string]machines.Command, receipts map[string]machines.CommandReceipt) (map[string]deletionState, error) {
	records, e := c.readDeletions(commands)
	if e != nil {
		return nil, e
	}
	ids := make([]string, 0, len(records))
	for id := range records {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var failures []error
	for _, id := range ids {
		if r, ok := receipts[id]; !ok || !validCommandReceipt(r, commands[id]) {
			failures = append(failures, errors.New("deletion assignment receipt missing"))
			continue
		}
		s, e := c.flushDeletion(ctx, records[id], commands[id])
		if e != nil {
			failures = append(failures, e)
			continue
		}
		records[id] = s
	}
	return records, errors.Join(failures...)
}
