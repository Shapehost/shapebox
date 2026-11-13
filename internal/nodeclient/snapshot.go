package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/machines"
)

type RuntimeSnapshot func(context.Context, string, hostruntime.SnapshotCommand, executiongrant.Grant) (hostruntime.SnapshotResult, error)
type RuntimeSnapshotLookup func(context.Context, string, hostruntime.SnapshotCommand) (hostruntime.SnapshotResult, bool, error)

func (c *Client) SetRuntimeSnapshotLookup(f RuntimeSnapshotLookup) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.runtimeSnapshotLookup = f
}

func (c *Client) SetRuntimeSnapshot(f RuntimeSnapshot) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.runtimeSnapshot = f
}

const snapshotInboxLimit = 1024

type snapshotState struct {
	Version       int                          `json:"version"`
	Command       hostruntime.SnapshotCommand  `json:"command"`
	CommandSHA256 string                       `json:"command_sha256"`
	Intent        bool                         `json:"intent"`
	Result        *hostruntime.SnapshotResult  `json:"result,omitempty"`
	Completion    *machines.SnapshotCompletion `json:"completion,omitempty"`
}

func validSnapshotCompletion(v machines.SnapshotCompletion, s snapshotState) bool {
	return s.Result != nil && v.OperationID == s.Command.OperationID && v.SnapshotID == s.Command.SnapshotID && v.CommandSHA256 == s.CommandSHA256 && v.ManifestSHA256 == s.Result.ManifestSHA256 && v.State == s.Result.State && v.DiskReservationHeld == (s.Command.Action == "create") && !v.CompletedAt.IsZero()
}
func validSnapshotState(s snapshotState) bool {
	return s.Version == 1 && s.Command.Valid() && s.CommandSHA256 == s.Command.SHA256() && (s.Result == nil || (s.Intent && s.Result.ValidateFor(s.Command) == nil)) && (s.Completion == nil || validSnapshotCompletion(*s.Completion, s))
}
func (c *Client) saveSnapshot(s snapshotState) error {
	if !validSnapshotState(s) {
		return errors.New("invalid snapshot inbox state")
	}
	dir := filepath.Join(c.cfg.StateDirectory, "snapshots")
	if err := c.ensureCommandInbox(dir); err != nil {
		return err
	}
	path := filepath.Join(dir, s.Command.OperationID+".json")
	if _, err := readFileState(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	raw, err := json.Marshal(s)
	if err != nil || len(raw) > 65536 {
		return errors.New("invalid snapshot inbox size")
	}
	f, err := os.CreateTemp(dir, ".pending-")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if err = f.Chmod(0600); err != nil {
		f.Close()
		return err
	}
	if _, err = f.Write(raw); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(name, path); err != nil {
		return err
	}
	return syncQualificationDir(dir)
}
func (c *Client) readSnapshots(ctx context.Context) (map[string]snapshotState, error) {
	out := map[string]snapshotState{}
	dir := filepath.Join(c.cfg.StateDirectory, "snapshots")
	if err := commandDirectorySafe(dir); os.IsNotExist(err) {
		return out, nil
	} else if err != nil {
		return nil, err
	}
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	entries, err := f.ReadDir(snapshotInboxLimit*2 + 1)
	f.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(entries) > snapshotInboxLimit*2 {
		return nil, errors.New("snapshot inbox exceeds bound")
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		path := filepath.Join(dir, entry.Name())
		raw, err := readFileState(path)
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(entry.Name(), ".pending-") {
			if err = os.Remove(path); err != nil {
				return nil, err
			}
			continue
		}
		var s snapshotState
		if !strings.HasSuffix(entry.Name(), ".json") || decodeCommandFile(raw, &s) != nil || !validSnapshotState(s) || entry.Name() != s.Command.OperationID+".json" {
			return nil, errors.New("invalid snapshot inbox binding")
		}
		out[s.Command.OperationID] = s
	}
	if len(out) > snapshotInboxLimit {
		return nil, errors.New("snapshot identity retention bound reached")
	}
	return out, syncQualificationDir(dir)
}
func (c *Client) flushSnapshot(ctx context.Context, s snapshotState) error {
	if s.Completion != nil {
		return nil
	}
	command := s.Command
	if s.Result == nil {
		c.mu.Lock()
		lookup, socket := c.runtimeSnapshotLookup, c.cfg.HelperSocket
		c.mu.Unlock()
		if lookup == nil || socket == "" {
			return errors.New("snapshot lookup unavailable")
		}
		result, found, err := lookup(ctx, socket, command)
		if err != nil {
			return err
		}
		if found {
			if result.ValidateFor(command) != nil {
				return errors.New("invalid historical snapshot receipt")
			}
			// A verified historical receipt resolves the exact operation even if
			// the prior send intent was lost with the node inbox. No grant or
			// mutation is needed to persist and report already completed work.
			s.Intent = true
			s.Result = &result
			if err = c.saveSnapshot(s); err != nil {
				return err
			}
		}
	}
	if s.Result == nil {
		var auth machines.SnapshotAuthorization
		if err := c.execPost(ctx, "/v1/nodes/snapshots/authorize", map[string]string{"operation_id": command.OperationID, "command_sha256": s.CommandSHA256}, &auth); err != nil {
			return err
		}
		p := auth.Grant.Payload
		scope := executiongrant.SnapshotCreateScope
		if command.Action == "delete" {
			scope = executiongrant.SnapshotDeleteScope
		}
		if p.Scope != scope || p.OperationID != command.OperationID || p.CommandSHA256 != s.CommandSHA256 || p.NodeID != command.SourceNodeID || p.NodeGenerationSHA256 != command.SourceNodeGenerationSHA256 || !time.Now().Before(p.ExpiresAt) || p.ExpiresAt.Sub(p.IssuedAt) > executiongrant.MaxLifetime {
			return errors.New("invalid snapshot authority binding")
		}
		c.mu.Lock()
		helper, socket := c.runtimeSnapshot, c.cfg.HelperSocket
		c.mu.Unlock()
		if helper == nil || socket == "" {
			return errors.New("snapshot helper unavailable")
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		s.Intent = true
		if err := c.saveSnapshot(s); err != nil {
			return err
		}
		// Only this immutable operation may be retried. The root snapshot journal
		// resolves interrupted pair publication; a new identity is never inferred.
		run, cancel := context.WithDeadline(ctx, p.ExpiresAt)
		result, err := helper(run, socket, command, auth.Grant)
		cancel()
		if err != nil {
			return errors.New("snapshot helper reply unavailable; exact intent retained")
		}
		if result.ValidateFor(command) != nil {
			return errors.New("invalid snapshot helper receipt")
		}
		s.Result = &result
		if err = c.saveSnapshot(s); err != nil {
			return err
		}
	}
	var response struct {
		Completion machines.SnapshotCompletion `json:"completion"`
		Replayed   bool                        `json:"replayed"`
	}
	if err := c.execPost(ctx, "/v1/nodes/snapshots/complete", s.Result, &response); err != nil {
		return err
	}
	if !validSnapshotCompletion(response.Completion, s) {
		return errors.New("invalid snapshot completion binding")
	}
	s.Completion = &response.Completion
	return c.saveSnapshot(s)
}
func (c *Client) ReconcileSnapshots(ctx context.Context) error {
	c.snapshotMu.Lock()
	defer c.snapshotMu.Unlock()
	c.mu.Lock()
	open, node := c.lock != nil, c.state.NodeID
	c.mu.Unlock()
	if !open {
		return errors.New("client closed")
	}
	records, err := c.readSnapshots(ctx)
	if err != nil {
		return err
	}
	ids := make([]string, 0, len(records))
	for id := range records {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	// Recover one saved result before any fresh authority, then one exact intent.
	for _, wantResult := range []bool{true, false} {
		for _, id := range ids {
			s := records[id]
			if s.Command.SourceNodeID != node {
				return errors.New("snapshot node identity changed")
			}
			if s.Completion == nil && (s.Result != nil) == wantResult {
				return c.flushSnapshot(ctx, s)
			}
		}
	}
	if len(records) >= snapshotInboxLimit {
		return nil
	}
	var response struct {
		Operation *machines.SnapshotOperation `json:"operation"`
	}
	if err = c.execPost(ctx, "/v1/nodes/snapshots/next", struct{}{}, &response); err != nil {
		return err
	}
	if response.Operation == nil {
		return nil
	}
	op := *response.Operation
	command := op.Command
	if !command.Valid() || command.SourceNodeID != node || op.NodeID != node || op.OperationID != command.OperationID || op.SnapshotID != command.SnapshotID || op.Action != command.Action || op.CommandSHA256 != command.SHA256() {
		return errors.New("invalid assigned snapshot command")
	}
	if old, ok := records[command.OperationID]; ok {
		if old.CommandSHA256 != command.SHA256() {
			return errors.New("snapshot operation identity changed")
		}
		return nil
	}
	s := snapshotState{Version: 1, Command: command, CommandSHA256: command.SHA256()}
	if err = c.saveSnapshot(s); err != nil {
		return err
	}
	return c.flushSnapshot(ctx, s)
}
func (c *Client) RunSnapshotWorker(ctx context.Context, onError func()) {
	for ctx.Err() == nil {
		run, cancel := context.WithTimeout(ctx, 100*time.Second)
		err := c.ReconcileSnapshots(run)
		cancel()
		if err != nil && ctx.Err() == nil && onError != nil {
			onError()
		}
		timer := time.NewTimer(2 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
