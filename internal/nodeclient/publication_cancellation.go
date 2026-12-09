package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

func samePublicationCancellation(a, b *machines.PublicationCancellation) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}
func (c *Client) publicationCancellation(ctx context.Context, command hostruntime.ExportCommand) (*machines.PublicationCancellation, error) {
	var reply struct {
		Cancellation *machines.PublicationCancellation `json:"cancellation"`
	}
	err := c.publicationPost(ctx, "cancellation-get", map[string]string{"publication_id": command.PublicationID, "command_sha256": command.SHA256()}, &reply)
	if err != nil {
		return nil, err
	}
	if reply.Cancellation != nil && !reply.Cancellation.ValidFor(command) {
		return nil, errors.New("invalid publication cancellation binding")
	}
	return reply.Cancellation, nil
}

// Only this goroutine observes cancellation while the synchronous worker owns
// publicationMu. It never reads or changes journal state. Returning from the
// work call joins every source/backend call before a drain receipt is persisted.
func (c *Client) flushPublication(ctx context.Context, s publicationState, settings publicationBackendSettings, runtime PublicationRuntime, socket string) error {
	if s.Released != nil || s.CancelReleased != nil {
		return nil
	}
	if s.Cancellation != nil {
		return c.flushPublicationCancellation(ctx, s, runtime, socket)
	}
	// A verified acknowledgement already won the control-plane transaction race.
	if s.Completion != nil {
		return c.flushPublicationSuccess(ctx, s, settings, runtime, socket)
	}
	cancellation, err := c.publicationCancellation(ctx, s.Command)
	if err != nil {
		return err
	}
	if cancellation != nil {
		s.Cancellation = cancellation
		if err = c.savePublication(s); err != nil {
			return err
		}
		return c.flushPublicationCancellation(ctx, s, runtime, socket)
	}
	work, cancelWork := context.WithCancel(ctx)
	watch, cancelWatch := context.WithCancel(ctx)
	type observation struct {
		cancellation *machines.PublicationCancellation
		err          error
	}
	done := make(chan observation, 1)
	go func() {
		timer := time.NewTicker(500 * time.Millisecond)
		defer timer.Stop()
		for {
			select {
			case <-watch.Done():
				done <- observation{}
				return
			case <-timer.C:
				cancellation, err := c.publicationCancellation(watch, s.Command)
				if err != nil && watch.Err() != nil {
					done <- observation{}
					return
				}
				if err != nil || cancellation != nil {
					cancelWork()
					done <- observation{cancellation, err}
					return
				}
			}
		}
	}()
	workErr := c.flushPublicationSuccess(work, s, settings, runtime, socket)
	cancelWork()
	cancelWatch()
	observed := <-done // No watcher or source/backend call survives this boundary.
	if observed.err != nil {
		return observed.err
	}
	if observed.cancellation == nil {
		return workErr
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	// Verification may have appended a result just as cancellation arrived. Never
	// replace that result with a cancellation-shaped result or lose later receipts.
	records, err := c.readPublications(ctx)
	if err != nil {
		return err
	}
	current, ok := records[s.Command.PublicationID]
	if !ok || current.CommandSHA256 != s.CommandSHA256 {
		return errors.New("publication disappeared during cancellation")
	}
	if current.Completion != nil || current.Released != nil {
		return errors.New("publication completion conflicts with cancellation")
	}
	current.Cancellation = observed.cancellation
	if err = c.savePublication(current); err != nil {
		return err
	}
	return c.flushPublicationCancellation(ctx, current, runtime, socket)
}

func validPublicationCancellationCompletion(v machines.PublicationCancellationCompletion, s publicationState, released bool) bool {
	if s.Cancellation == nil || !s.Drained || !v.ValidFor(s.Command) || !samePublicationCancellation(&v.Cancellation, s.Cancellation) || v.Decision.Outcome != "canceled" {
		return false
	}
	if !released {
		return v.State == "drained" || v.State == "released"
	}
	return s.CancelCompletion != nil && s.CancelHelperReleased != nil && v.State == "released" && v.DrainedAt.Equal(s.CancelCompletion.DrainedAt) && v.Decision.SHA256() == s.CancelCompletion.Decision.SHA256()
}
func (c *Client) flushPublicationCancellation(ctx context.Context, s publicationState, runtime PublicationRuntime, socket string) error {
	if s.CancelReleased != nil {
		return nil
	}
	if s.Cancellation == nil || s.Completion != nil || s.HelperReleased != nil || s.Released != nil {
		return errors.New("invalid cancellation branch")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Startup owns the client state lock and has no earlier worker. In-process
	// cancellation reaches here only after the synchronous worker and watcher join.
	if !s.Drained {
		s.Drained = true
		if err := c.savePublication(s); err != nil {
			return err
		}
	}
	if s.CancelCompletion == nil {
		var reply struct {
			Completion machines.PublicationCancellationCompletion `json:"completion"`
			Replayed   bool                                       `json:"replayed"`
		}
		if err := c.publicationPost(ctx, "drained", s.Cancellation, &reply); err != nil {
			return err
		}
		if !validPublicationCancellationCompletion(reply.Completion, s, false) {
			return errors.New("invalid publication drain acknowledgement")
		}
		s.CancelCompletion = &reply.Completion
		if err := c.savePublication(s); err != nil {
			return err
		}
	}
	if s.CancelHelperReleased == nil {
		if runtime.Lookup == nil || runtime.Release == nil || socket == "" {
			return errors.New("publication cancellation release runtime unavailable")
		}
		status, found, err := c.publicationLookup(ctx, runtime, socket, s.Command)
		if err != nil {
			return err
		}
		decision := s.CancelCompletion.Decision
		if found && (!status.ValidFor(s.Command) || status.Decision != nil && status.Decision.SHA256() != decision.SHA256()) {
			return errors.New("publication cancellation source conflicts")
		}
		if !found || status.State != "released" {
			grant, err := c.publicationGrant(ctx, s.Command, executiongrant.SnapshotExportReleaseScope, decision.SHA256())
			if err != nil {
				return err
			}
			call, cancel := context.WithTimeout(ctx, 10*time.Second)
			status, err = runtime.Release(call, socket, s.Command, decision, grant)
			cancel()
			if err != nil {
				return errors.New("publication cancellation release incomplete; holds retained")
			}
		}
		if !status.ValidFor(s.Command) || status.State != "released" || status.Decision == nil || status.Decision.SHA256() != decision.SHA256() {
			return errors.New("invalid publication cancellation release receipt")
		}
		s.CancelHelperReleased = &status
		if err = c.savePublication(s); err != nil {
			return err
		}
	}
	var reply struct {
		Completion machines.PublicationCancellationCompletion `json:"completion"`
		Replayed   bool                                       `json:"replayed"`
	}
	request := struct {
		Cancellation machines.PublicationCancellation `json:"cancellation"`
		Receipt      hostruntime.ExportStatus         `json:"receipt"`
	}{*s.Cancellation, *s.CancelHelperReleased}
	if err := c.publicationPost(ctx, "cancellation-released", request, &reply); err != nil {
		return err
	}
	if !validPublicationCancellationCompletion(reply.Completion, s, true) {
		return errors.New("invalid cancellation release acknowledgement")
	}
	s.CancelReleased = &reply.Completion
	return c.savePublication(s)
}

// errPublicationInboxFull refuses a cancellation for a command the node has
// not journaled when the journal holds publicationInboxLimit identities.
var errPublicationInboxFull = errors.New("publication cancellation inbox full")

// Cancellation discovery precedes ordinary queue/backend admission, including
// recovery of a dispatched command whose node journal was lost before Begin.
func (c *Client) nextPublicationCancellation(ctx context.Context, records map[string]publicationState, node string, runtime PublicationRuntime, socket string) (bool, error) {
	var reply struct {
		Cancellation *machines.PublicationCancellation `json:"cancellation"`
	}
	if err := c.publicationPost(ctx, "cancellation-next", struct{}{}, &reply); err != nil {
		return false, err
	}
	if reply.Cancellation == nil {
		return false, nil
	}
	cancellation := reply.Cancellation
	command := cancellation.Command
	if !cancellation.ValidFor(command) || command.NodeID != node {
		return false, errors.New("assigned publication cancellation binding mismatch")
	}
	s, exists := records[command.PublicationID]
	if exists {
		if s.CommandSHA256 != command.SHA256() || s.Completion != nil || s.Released != nil || (s.Cancellation != nil && !samePublicationCancellation(s.Cancellation, cancellation)) {
			return false, errors.New("publication cancellation identity conflicts")
		}
	} else {
		if len(records) >= publicationInboxLimit {
			return false, &publicationInboxFullError{*cancellation}
		}
		for _, old := range records {
			if old.Command.OperationID == command.OperationID {
				return false, errors.New("publication cancellation operation reused")
			}
		}
		s = publicationState{Version: 1, Command: command, CommandSHA256: command.SHA256()}
	}
	s.Cancellation = cancellation
	if err := c.savePublication(s); err != nil {
		return false, err
	}
	return true, c.flushPublicationCancellation(ctx, s, runtime, socket)
}
