package nodeclient

import (
	"context"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

func (c *Client) publicationRestoreAbortPost(ctx context.Context, action string, in, out any) error {
	call, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return c.execPost(call, "/v1/nodes/publication-restores/"+action, in, out)
}
func (c *Client) getPublicationRestoreAbort(ctx context.Context, command machines.Command) (*machines.PublicationRestoreAbort, error) {
	var reply struct {
		Abort *machines.PublicationRestoreAbort `json:"abort"`
	}
	err := c.publicationRestoreAbortPost(ctx, "abort-get", map[string]string{"operation_id": command.OperationID, "command_sha256": command.SHA256()}, &reply)
	if err != nil {
		return nil, restoreStage(PublicationRestoreControlPlane, err)
	}
	if reply.Abort != nil && !reply.Abort.ValidFor(command) {
		return nil, errors.New("publication restore abort identity differs")
	}
	return reply.Abort, nil
}
func (c *Client) reconcilePublicationRestoreAbort(ctx context.Context, command machines.Command, runtime PublicationRestoreRuntime, socket string) (bool, error) {
	s, found, err := c.readPublicationRestore(command)
	if err != nil {
		return false, err
	}
	if found && s.Abort != nil {
		return true, c.flushPublicationRestoreAbort(ctx, command, s, runtime, socket)
	}
	abort, err := c.getPublicationRestoreAbort(ctx, command)
	if err != nil {
		return false, err
	}
	if abort == nil {
		return false, nil
	}
	if !found {
		spec, err := command.PublicationRestoreSpec()
		if err != nil {
			return false, err
		}
		s = publicationRestoreState{Version: 1, Spec: spec}
	}
	s.Abort = &abort.Abort
	if err = c.savePublicationRestore(command, s); err != nil {
		return false, err
	}
	return true, c.flushPublicationRestoreAbort(ctx, command, s, runtime, socket)
}

// The watcher is independent of publicationRestoreMu and only cancels work. All
// journal changes occur after the synchronous import and watcher have joined.
func (c *Client) importPublication(ctx context.Context, command machines.Command, settings publicationBackendSettings, runtime PublicationRestoreRuntime, socket string) error {
	work, cancelWork := context.WithCancel(ctx)
	watch, cancelWatch := context.WithCancel(ctx)
	type observation struct {
		abort *machines.PublicationRestoreAbort
		err   error
	}
	done := make(chan observation, 1)
	go func() {
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-watch.Done():
				done <- observation{}
				return
			case <-ticker.C:
				abort, err := c.getPublicationRestoreAbort(watch, command)
				if err != nil && watch.Err() != nil {
					done <- observation{}
					return
				}
				if err != nil || abort != nil {
					cancelWork()
					done <- observation{abort, err}
					return
				}
			}
		}
	}()
	workErr := c.importPublicationBytes(work, command, settings, runtime, socket)
	cancelWork()
	cancelWatch()
	observed := <-done
	if observed.err != nil {
		return restoreStage(PublicationRestoreControlPlane, observed.err)
	}
	if observed.abort == nil {
		return workErr
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s, found, err := c.readPublicationRestore(command)
	if err != nil {
		return err
	}
	if !found {
		return errors.New("publication restore intent disappeared during abort")
	}
	s.Abort = &observed.abort.Abort
	if err = c.savePublicationRestore(command, s); err != nil {
		return restoreStage(PublicationRestoreJournal, err)
	}
	return restoreStage(PublicationRestoreAbortFailed, c.flushPublicationRestoreAbort(ctx, command, s, runtime, socket))
}
func validPublicationRestoreAbortCompletion(v machines.PublicationRestoreAbort, s publicationRestoreState, released bool) bool {
	if s.Abort == nil || !s.Drained || !v.ValidFor(v.Command) || v.Command.SHA256() != s.Spec.Restore.CommandSHA256 || !v.Abort.ValidFor(s.Spec) || v.Abort.SHA256() != s.Abort.SHA256() {
		return false
	}
	if !released {
		return v.State == "drained" || v.State == "released"
	}
	return v.State == "released" && s.AbortCompletion != nil && s.AbortReceipt != nil && v.DrainedAt != nil && s.AbortCompletion.DrainedAt != nil && v.DrainedAt.Equal(*s.AbortCompletion.DrainedAt) && v.Receipt != nil && v.Receipt.ValidFor(*s.Abort) && v.Receipt.RemovedAt.Equal(s.AbortReceipt.RemovedAt)
}
func validPublicationRestoreAbortSuperseded(v machines.PublicationRestoreAbort, s publicationRestoreState) bool {
	return s.Abort != nil && v.ValidFor(v.Command) && v.Command.SHA256() == s.Spec.Restore.CommandSHA256 && v.Abort.ValidFor(s.Spec) && v.Abort.SHA256() == s.Abort.SHA256() && v.State == "superseded"
}
func (c *Client) savePublicationRestoreAbortSuperseded(command machines.Command, s publicationRestoreState, v machines.PublicationRestoreAbort) error {
	if !validPublicationRestoreAbortSuperseded(v, s) {
		return errors.New("invalid publication restore abort supersession")
	}
	s.AbortSuperseded = &v
	return c.savePublicationRestore(command, s)
}
func (c *Client) flushPublicationRestoreAbort(ctx context.Context, command machines.Command, s publicationRestoreState, runtime PublicationRestoreRuntime, socket string) error {
	if s.AbortReleased != nil || s.AbortSuperseded != nil {
		return nil
	}
	if s.Abort == nil || !s.Abort.ValidFor(s.Spec) {
		return errors.New("invalid publication restore abort")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	observed, err := c.getPublicationRestoreAbort(ctx, command)
	if err != nil {
		return err
	}
	if observed == nil || observed.Abort.SHA256() != s.Abort.SHA256() {
		return errors.New("publication restore abort disappeared or changed")
	}
	if observed.State == "superseded" {
		return c.savePublicationRestoreAbortSuperseded(command, s, *observed)
	}
	if !s.Drained {
		s.Drained = true
		if err := c.savePublicationRestore(command, s); err != nil {
			return err
		}
	}
	if s.AbortCompletion == nil {
		var reply machines.PublicationRestoreAbort
		if err := c.publicationRestoreAbortPost(ctx, "abort-drain", struct {
			Abort hostruntime.PublicationImportAbort `json:"abort"`
		}{*s.Abort}, &reply); err != nil {
			return err
		}
		if reply.State == "superseded" {
			return c.savePublicationRestoreAbortSuperseded(command, s, reply)
		}
		if !validPublicationRestoreAbortCompletion(reply, s, false) {
			return errors.New("invalid publication restore drain acknowledgement")
		}
		s.AbortCompletion = &reply
		if err := c.savePublicationRestore(command, s); err != nil {
			return err
		}
	}
	if s.AbortReceipt == nil {
		if runtime.AbortLookup == nil || runtime.Abort == nil || socket == "" {
			return errors.New("publication restore abort helper unavailable")
		}
		call, cancel := context.WithTimeout(ctx, 10*time.Second)
		receipt, found, err := runtime.AbortLookup(call, socket, command, *s.Abort)
		cancel()
		if err != nil {
			return err
		}
		if found && !receipt.ValidFor(*s.Abort) {
			return errors.New("publication restore abort receipt differs")
		}
		if !found {
			var grant executiongrant.Grant
			if err = c.publicationRestoreAbortPost(ctx, "abort-authorize", struct {
				Abort hostruntime.PublicationImportAbort `json:"abort"`
			}{*s.Abort}, &grant); err != nil {
				return err
			}
			p := grant.Payload
			now := time.Now()
			if p.Scope != executiongrant.PublicationRestoreAbortScope || p.CommandSHA256 != s.Abort.SHA256() || p.OperationID != s.Abort.AbortOperationID || p.NodeID != command.NodeID || p.NodeGenerationSHA256 != command.NodeGeneration || p.IssuedAt.IsZero() || p.IssuedAt.After(now.Add(time.Second)) || !now.Before(p.ExpiresAt) || p.ExpiresAt.Sub(p.IssuedAt) > executiongrant.MaxLifetime {
				return errors.New("invalid publication restore abort authority")
			}
			call, cancel = context.WithTimeout(ctx, 10*time.Second)
			receipt, err = runtime.Abort(call, socket, command, *s.Abort, grant)
			cancel()
			if err != nil {
				return err
			}
		}
		if !receipt.ValidFor(*s.Abort) {
			return errors.New("invalid publication restore abort receipt")
		}
		s.AbortReceipt = &receipt
		if err := c.savePublicationRestore(command, s); err != nil {
			return err
		}
	}
	var reply machines.PublicationRestoreAbort
	if err := c.publicationRestoreAbortPost(ctx, "abort-complete", struct {
		Receipt hostruntime.PublicationImportAbortReceipt `json:"receipt"`
	}{*s.AbortReceipt}, &reply); err != nil {
		return err
	}
	if reply.State == "superseded" {
		return c.savePublicationRestoreAbortSuperseded(command, s, reply)
	}
	if !validPublicationRestoreAbortCompletion(reply, s, true) {
		return errors.New("invalid publication restore abort completion")
	}
	s.AbortReleased = &reply
	return c.savePublicationRestore(command, s)
}
