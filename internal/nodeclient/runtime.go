package nodeclient

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"path/filepath"
	"time"
)

type RuntimeAuthorizedStop func(context.Context, string, machines.Command, executiongrant.Grant, string) (hostruntime.PersistentStatus, error)

func (c *Client) SetRuntimeAuthorizedStop(stop RuntimeAuthorizedStop) {
	c.setLifecycleHook(func() { c.runtimeAuthorizedStop = stop })
}

type RuntimeStart func(context.Context, string, machines.Command, executiongrant.Grant) (hostruntime.PersistentStatus, error)
type RuntimeOperation func(context.Context, string, string) (hostruntime.PersistentStatus, error)

func (c *Client) SetRuntimeHelpers(start RuntimeStart, inspect, stop RuntimeOperation) {
	c.setLifecycleHook(func() {
		c.runtimeStart = start
		c.runtimeInspect = inspect
		c.runtimeStop = stop
	})
}

// RuntimeCommand operates only on a durably received assignment. A delivery
// receipt is never launch authority: every start fetches a fresh signed grant.
// It holds lifecycleMu, not mu, across the helper and control-plane calls.
func (c *Client) RuntimeCommand(ctx context.Context, operation, action string) (hostruntime.PersistentStatus, error) {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
	var empty hostruntime.PersistentStatus
	if c.lock == nil || c.cfg.HelperSocket == "" || !qualificationHex32.MatchString(operation) {
		return empty, errors.New("invalid runtime command configuration")
	}
	if action != "start" && action != "inspect" && action != "stop" {
		return empty, errors.New("unknown runtime action")
	}
	ctx, cancel := context.WithTimeout(ctx, 140*time.Second)
	defer cancel()
	commands, receipts, e := c.readCommandInbox(filepath.Join(c.cfg.StateDirectory, "command-inbox"))
	if e != nil {
		return empty, e
	}
	command, found := commands[operation]
	receipt, received := receipts[operation]
	if !found || !received || !validCommandReceipt(receipt, command) {
		return empty, errors.New("durably received assignment required")
	}
	var status hostruntime.PersistentStatus
	switch action {
	case "start":
		if command.Version == 4 && command.Action == "machine.restore.publication" {
			journal, _, err := c.readPublicationRestore(command)
			if err != nil {
				return empty, err
			}
			if journal.Abort != nil {
				return empty, errors.New("publication restore was aborted")
			}
		}
		// A current owned runtime or immutable terminal receipt is an inspect
		// replay, not a new launch; no fresh start capability is needed.
		if c.runtimeLookup != nil {
			existing, lookupErr := c.runtimeLookup(ctx, c.cfg.HelperSocket, operation)
			if lookupErr != nil {
				return empty, lookupErr
			}
			if existing != nil {
				status = *existing
				break
			}
		}
		if command.Version == 5 || command.Version == 6 || command.Version == 7 {
			return empty, errors.New("checkpoint resume requires dedicated authority")
		}
		if prepared, err := c.publicationRestorePrepared(command); err != nil || !prepared {
			if err != nil {
				return empty, err
			}
			return empty, errors.New("publication restore import not prepared")
		}
		var grant executiongrant.Grant
		if e = c.post(ctx, "/v1/nodes/commands/authorize-start", map[string]string{"operation_id": operation, "command_sha256": command.SHA256()}, &grant, true); e != nil {
			return empty, e
		}
		if c.runtimeStart == nil {
			return empty, errors.New("runtime helper unavailable")
		}
		status, e = c.runtimeStart(ctx, c.cfg.HelperSocket, command, grant)
	case "inspect":
		if c.runtimeInspect == nil {
			return empty, errors.New("runtime helper unavailable")
		}
		status, e = c.runtimeInspect(ctx, c.cfg.HelperSocket, operation)
	case "stop":
		if c.runtimeStop == nil {
			return empty, errors.New("runtime helper unavailable")
		}
		status, e = c.runtimeStop(ctx, c.cfg.HelperSocket, operation)
	}
	if e != nil {
		return empty, e
	}
	if status.OperationID != operation || status.CommandSHA256 != command.SHA256() || status.Version != 1 || status.Scope != "persistent_linux_runtime" {
		return empty, errors.New("invalid runtime observation binding")
	}
	if e = c.reportRuntime(ctx, status, command); e != nil {
		return status, e
	}
	return status, nil
}
