package nodeclient

import (
	"context"
	"errors"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/machines"
	"time"
)

type transitionResumeState struct {
	Command   machines.Command                              `json:"command"`
	Execution *hostruntime.TransitionResumeExecution        `json:"execution,omitempty"`
	Authority *hostruntime.TransitionExecutionAuthorization `json:"authority,omitempty"`
	Result    *hostruntime.TransitionResumeResult           `json:"result,omitempty"`
}

func transitionResumeGrant(c machines.Command, e hostruntime.TransitionResumeExecution, g executiongrant.Grant) bool {
	p := g.Payload
	return e.Valid() && p.Scope == executiongrant.CheckpointTransitionResumeScope && p.CommandSHA256 == e.SHA256() && p.NodeID == c.NodeID && p.NodeGenerationSHA256 == c.NodeGeneration && p.OperationID == c.OperationID && !p.IssuedAt.Before(e.Preparation.PreparedAt) && !p.ExpiresAt.After(e.Preparation.ExpiresAt) && p.ExpiresAt.After(p.IssuedAt) && p.ExpiresAt.Sub(p.IssuedAt) <= executiongrant.CheckpointMaxLifetime
}
func (s checkpointState) validTransitionResume() bool {
	v := s.TransitionResume
	if v == nil || s.Version != 1 || v.Command.Version != 7 || !v.Command.Valid() || v.Command.CheckpointTransition == nil || v.Command.SHA256() != s.SHA256 || v.Command.CheckpointTransition.Manifest.CheckpointID != s.CheckpointID {
		return false
	}
	if v.Execution != nil && (!v.Execution.Valid() || v.Execution.Request.Command.SHA256() != s.SHA256) {
		return false
	}
	if v.Authority != nil && (v.Execution == nil || v.Authority.Version != 1 || !sameCheckpointJSON(v.Authority.Execution, *v.Execution) || !transitionResumeGrant(v.Command, *v.Execution, v.Authority.Grant)) {
		return false
	}
	if s.Intent && v.Authority == nil {
		return false
	}
	if v.Result != nil && (!s.Intent || !v.Result.ValidForExecution(*v.Execution)) {
		return false
	}
	if s.Completed && v.Result == nil {
		return false
	}
	rest := s
	rest.TransitionResume = nil
	rest.Version = 0
	rest.Phase = ""
	rest.CheckpointID = ""
	rest.SHA256 = ""
	rest.Intent = false
	rest.Completed = false
	return rest == (checkpointState{})
}

// ErrTransitionCanceled reports that the control plane canceled this exact
// admitted transition before any launch authority was issued (G18). No grant
// exists, so the node holds nothing to recover; its local delivery journal for
// the command, if any, was discarded.
var ErrTransitionCanceled = errors.New("admitted transition was canceled by the control plane before any launch authority; nothing was launched and the local delivery journal is discarded")

// transitionCanceledResponse is the typed CP refusal for a canceled command.
func transitionCanceledResponse(err error) bool {
	var r *RequestError
	return errors.As(err, &r) && r.Status == 409 && r.Reason == machines.TransitionCanceled
}

// discardCanceledTransitionJournal removes the exact delivery record of a
// canceled command. Only a record that holds no execution authority, no launch
// intent and no result is eligible: the CP cancels only with zero grant rows,
// and every grant is signed with its row (a lost reply leaves the row, which
// refuses the cancellation), so such a record can never hold authority that
// recovery needs. Callers hold checkpointMu.
func (c *Client) discardCanceledTransitionJournal(s checkpointState) error {
	records, err := c.readCheckpointInventoryMode(false, false)
	if err != nil {
		return err
	}
	return c.compactCheckpointRecords(records, func(r checkpointState) bool {
		v := r.TransitionResume
		return r.Phase == "transition-resume" && r.CheckpointID == s.CheckpointID && r.SHA256 == s.SHA256 && v != nil && v.Authority == nil && v.Result == nil && !r.Intent && !r.Completed
	})
}

// DeliverTransitionResume operates only on an exact admitted checkpoint/hash.
// It neither enrolls nor runs generic reconciliation. Authorization uncertainty
// preserves the same execution; launch uncertainty permits lookup only.
func (c *Client) DeliverTransitionResume(ctx context.Context, checkpointID, hash string) error {
	if !qualificationHex32.MatchString(checkpointID) || !qualificationHex64.MatchString(hash) {
		return errors.New("exact checkpoint and command hash required")
	}
	c.checkpointMu.Lock()
	defer c.checkpointMu.Unlock()
	c.mu.Lock()
	open, node := c.lock != nil, c.state.NodeID
	identityErr := c.validateIssued(issuedIdentity{NodeID: node, CertificatePEM: string(c.state.CertificatePEM), CAPEM: string(c.nodeCA)}, c.state.KeyPEM)
	c.mu.Unlock()
	if !open || identityErr != nil {
		return errors.New("installed node identity required")
	}
	records, err := c.readCheckpointInventoryMode(false, false)
	if err != nil {
		return err
	}
	for _, s := range records {
		n, _, _, _ := s.binding()
		if n != node {
			return errors.New("foreign checkpoint journal")
		}
		if s.Phase == "transition-resume" && s.CheckpointID == checkpointID {
			if s.SHA256 != hash {
				return errors.New("transition selection changed")
			}
			return c.flushTransitionResume(ctx, s)
		}
	}
	if len(records) >= 16 {
		return errors.New("transition journal retention bound")
	}
	var selected struct {
		Checkpoint machines.TransitionOperation `json:"checkpoint"`
	}
	if err = c.checkpointPost(ctx, "/v1/nodes/checkpoints/transition-resume-select", map[string]string{"checkpoint_id": checkpointID, "command_sha256": hash}, &selected); err != nil {
		if transitionCanceledResponse(err) {
			return ErrTransitionCanceled
		}
		return err
	}
	command := selected.Checkpoint.Command
	if command.NodeID != node || selected.Checkpoint.CheckpointID != checkpointID || command.SHA256() != hash {
		return errors.New("invalid transition selection")
	}
	if result := selected.Checkpoint.Result; result != nil {
		if command.Version != 7 || !command.Valid() || !result.ValidFor(*command.CheckpointTransition) {
			return errors.New("invalid acknowledged transition result")
		}
		// CP already committed this exact historical receipt. Reconstitute ordinary
		// lifecycle bookkeeping after cache compaction without preparing or launching.
		return c.prepareCheckpointResume(ctx, command)
	}
	s := checkpointState{Version: 1, Phase: "transition-resume", CheckpointID: checkpointID, SHA256: hash, TransitionResume: &transitionResumeState{Command: command}}
	if !s.valid() {
		return errors.New("invalid transition command")
	}
	if err = c.saveCheckpoint(s); err != nil {
		return err
	}
	return c.flushTransitionResume(ctx, s)
}
func (c *Client) flushTransitionResume(ctx context.Context, s checkpointState) error {
	if !s.valid() {
		return errors.New("invalid transition launch journal")
	}
	if s.Completed {
		return nil
	}
	c.mu.Lock()
	runtime, socket, node := c.checkpointRuntime, c.cfg.HelperSocket, c.state.NodeID
	c.mu.Unlock()
	v := s.TransitionResume
	command := v.Command
	q := *command.CheckpointTransition
	if socket == "" || node != command.NodeID || runtime.TransitionResumeLookup == nil {
		return errors.New("transition helper unavailable")
	}
	save := func() error { return c.saveCheckpoint(s) }
	// A typed cancellation answer discards only a record without authority.
	canceled := func(err error) error {
		if !transitionCanceledResponse(err) || v.Authority != nil || v.Result != nil || s.Intent {
			return err
		}
		if e := c.discardCanceledTransitionJournal(s); e != nil {
			return errors.Join(err, e)
		}
		return ErrTransitionCanceled
	}
	if v.Result == nil && s.Intent {
		result, found, err := runtime.TransitionResumeLookup(ctx, socket, q)
		if err != nil {
			return err
		}
		if !found {
			return errors.New("transition launch uncertain; explicit terminal recovery required")
		}
		if !result.ValidForExecution(*v.Execution) {
			return errors.New("invalid committed transition result")
		}
		v.Result = &result
		if err = save(); err != nil {
			return err
		}
	}
	if v.Result == nil {
		if runtime.TransitionResumePrepare == nil || runtime.TransitionResumeExecute == nil {
			return errors.New("transition launch unavailable")
		}
		if v.Execution == nil {
			var response struct {
				Request hostruntime.TransitionResumePreparationRequest `json:"request"`
				Grant   executiongrant.Grant                           `json:"grant"`
			}
			if err := c.checkpointPost(ctx, "/v1/nodes/checkpoints/transition-resume-prepare-authorize", map[string]string{"checkpoint_id": s.CheckpointID, "command_sha256": s.SHA256}, &response); err != nil {
				return canceled(err)
			}
			request, g := response.Request, response.Grant.Payload
			now := time.Now().UTC()
			if !request.ValidAt(now) || request.Command.SHA256() != s.SHA256 || g.Scope != executiongrant.CheckpointTransitionPrepareScope || g.CommandSHA256 != request.SHA256() || g.NodeID != node || g.NodeGenerationSHA256 != command.NodeGeneration || g.OperationID != command.OperationID || request.ExpiresAt.After(g.ExpiresAt) || g.IssuedAt.After(now.Add(5*time.Second)) {
				return errors.New("invalid preparation authority")
			}
			prep, err := runtime.TransitionResumePrepare(ctx, socket, request, response.Grant)
			if err != nil {
				// CKP-12: journal and report the typed cause; the delivery
				// still fails with the original error.
				c.reportTransitionResumeFailure(ctx, command, "prepare", err)
				return err
			}
			execution := hostruntime.TransitionResumeExecution{Version: 1, Request: request, Preparation: prep}
			if !execution.ValidAt(time.Now().UTC()) {
				return errors.New("invalid transition preparation")
			}
			// This exact request survives CP issuance or reply loss. Never replace it
			// with another session after any execution grant might have been issued.
			v.Execution = &execution
			if err = save(); err != nil {
				return err
			}
		}
		if v.Authority == nil {
			var existing struct {
				Grant executiongrant.Grant `json:"grant"`
				Found bool                 `json:"found"`
			}
			if err := c.checkpointPost(ctx, "/v1/nodes/checkpoints/transition-resume-authorization-lookup", v.Execution, &existing); err != nil {
				return canceled(err)
			}
			grant := existing.Grant
			if !existing.Found {
				var response struct {
					Grant executiongrant.Grant `json:"grant"`
				}
				if err := c.checkpointPost(ctx, "/v1/nodes/checkpoints/transition-resume-authorize", v.Execution, &response); err != nil {
					return canceled(err)
				}
				grant = response.Grant
			}
			if !transitionResumeGrant(command, *v.Execution, grant) {
				return errors.New("invalid transition execution authority")
			}
			v.Authority = &hostruntime.TransitionExecutionAuthorization{Version: 1, Execution: *v.Execution, Grant: grant}
			if err := save(); err != nil {
				return err
			}
		}
		// Retain expired authority for the explicit no-delivery recovery path.
		now := time.Now().UTC()
		g := v.Authority.Grant.Payload
		if !v.Execution.ValidAt(now) || now.Before(g.IssuedAt) || !now.Before(g.ExpiresAt) {
			return errors.New("transition authorization expired; explicit no-delivery recovery required")
		}
		if err := c.prepareCheckpointResume(ctx, command); err != nil {
			return err
		}
		s.Intent = true
		if err := save(); err != nil {
			return err
		}
		result, err := runtime.TransitionResumeExecute(ctx, socket, *v.Authority)
		if err != nil {
			c.reportTransitionResumeFailure(ctx, command, "launch", err)
			return err
		}
		if !result.ValidForExecution(*v.Execution) {
			return errors.New("invalid transition launch result")
		}
		v.Result = &result
		if err = save(); err != nil {
			return err
		}
	}
	// A helper result is historical launch evidence, never a new liveness report.
	if err := c.prepareCheckpointResume(ctx, command); err != nil {
		return err
	}
	var ack struct {
		Checkpoint *machines.TransitionOperation `json:"checkpoint"`
		Replayed   bool                          `json:"replayed"`
	}
	if err := c.checkpointPost(ctx, "/v1/nodes/checkpoints/transition-resume-complete", v.Result, &ack); err != nil {
		return err
	}
	if ack.Checkpoint == nil || ack.Checkpoint.CheckpointID != s.CheckpointID || ack.Checkpoint.Command.SHA256() != s.SHA256 || !sameCheckpointJSON(ack.Checkpoint.Result, v.Result) {
		return errors.New("invalid transition completion acknowledgement")
	}
	s.Completed = true
	return save()
}

// A completed CP terminal/ambiguous acknowledgement closes this exact launch.
// Compact only its local delivery cache; protected helper evidence and all other
// pending journals remain intact. Callers hold checkpointMu.
func (c *Client) retireTransitionLaunchJournal(q hostruntime.TransitionResumeCommand) error {
	if !q.Valid() {
		return errors.New("invalid retired transition identity")
	}
	records, err := c.readCheckpointInventoryMode(false, false)
	if err != nil {
		return err
	}
	return c.compactCheckpointRecords(records, func(s checkpointState) bool {
		return s.Phase == "transition-resume" && s.SHA256 == q.SHA256() && s.TransitionResume != nil && s.TransitionResume.Command.OperationID == q.Identity.OperationID
	})
}
