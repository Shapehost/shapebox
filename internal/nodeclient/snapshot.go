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

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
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
	// The inbox is created, checked and written by descriptor beneath the
	// pinned state directory (SEC-90).
	dir, err := c.ensureCommandJournal("snapshots")
	if err != nil {
		return err
	}
	defer dir.Close()
	name := s.Command.OperationID + ".json"
	if _, err := readFileStateAt(dir, name); err != nil && !os.IsNotExist(err) {
		return err
	}
	raw, err := json.Marshal(s)
	if err != nil || len(raw) > 65536 {
		return errors.New("invalid snapshot inbox size")
	}
	return publishJournalRecordAt(dir, name, raw)
}
func (c *Client) readSnapshots(ctx context.Context) (map[string]snapshotState, error) {
	out := map[string]snapshotState{}
	// The inbox is read, repaired and fsynced by descriptor beneath the
	// pinned state directory (SEC-90).
	dir, err := openCommandJournal(filepath.Join(c.cfg.StateDirectory, "snapshots"))
	if os.IsNotExist(err) {
		return out, nil
	} else if err != nil {
		return nil, err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(snapshotInboxLimit*2 + 1)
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
		raw, err := readFileStateAt(dir, entry.Name())
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(entry.Name(), ".pending-") {
			if err = unlinkJournalAt(dir, entry.Name()); err != nil {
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
	return out, syncJournal(dir)
}

// Operation-scoped failures may defer this source for one poll. Journal
// errors, invalid receipts and unverified grant bindings remain hard stops.
func snapshotCanDefer(err error) bool { return errors.Is(err, hostruntime.ErrSnapshotUnavailable) }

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
			var refusal *RequestError
			// Retryable alone includes TLS and redirect errors and incomplete
			// responses. Only a complete server refusal can defer this source.
			if errors.As(err, &refusal) && (refusal.Status == 409 || refusal.Status == 429 || (refusal.Status >= 500 && refusal.Status < 600)) {
				return hostruntime.ErrSnapshotUnavailable
			}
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
			if snapshotCanDefer(err) {
				return hostruntime.ErrSnapshotUnavailable
			}
			return errors.New("snapshot helper failed; exact intent retained")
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
	var pending []string
	var receipt string
	for id, s := range records {
		if s.Command.SourceNodeID != node {
			return errors.New("snapshot node identity changed")
		}
		if s.Completion != nil {
			continue
		}
		if s.Result != nil {
			if receipt == "" || id < receipt {
				receipt = id
			}
			continue
		}
		pending = append(pending, id)
	}
	// A durable result is always reported before another dispatch. A helper
	// error leaves the exact send intent intact. Alternate one independent
	// poll with one retry, even if a peer repeatedly refuses the new hint.
	if receipt != "" {
		return c.flushSnapshot(ctx, records[receipt])
	}
	sort.Strings(pending)
	seek := c.snapshotSeekIndependent
	c.snapshotSeekIndependent = false
	var request struct {
		Busy []string `json:"busy_source_machine_ids,omitempty"`
	}
	if len(pending) > 0 {
		if !seek || len(records) >= snapshotInboxLimit {
			i := sort.SearchStrings(pending, c.snapshotRetryNext)
			if i == len(pending) {
				i = 0
			}
			id := pending[i]
			err := c.flushSnapshot(ctx, records[id])
			c.snapshotSeekIndependent = snapshotCanDefer(err)
			if c.snapshotSeekIndependent || err == nil {
				c.snapshotRetryNext = pending[(i+1)%len(pending)]
			} else {
				c.snapshotRetryNext = id
			}
			return err
		}
		for _, id := range pending {
			request.Busy = append(request.Busy, records[id].Command.SourceMachineID)
		}
	}
	if len(records) >= snapshotInboxLimit {
		return nil
	}
	var response struct {
		Operation *machines.SnapshotOperation `json:"operation"`
	}
	if err = c.execPost(ctx, "/v1/nodes/snapshots/next", request, &response); err != nil {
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
	for _, source := range request.Busy {
		if source == command.SourceMachineID {
			return errors.New("snapshot source already has pending work")
		}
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
	err = c.flushSnapshot(ctx, s)
	if snapshotCanDefer(err) {
		c.snapshotSeekIndependent = len(pending) == 0
	} else if err != nil {
		// Pin a hard failure even when it came from an independent poll.
		// Retrying a different, deferrable source could otherwise hide it.
		c.snapshotRetryNext = command.OperationID
	}
	return err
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
