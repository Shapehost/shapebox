package hostruntime

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/guestfilestreambridge"
	"reflect"
	"time"
)

func warmSource(s checkpoint.Source, epoch string) guestfilestream.Runtime {
	return guestfilestream.Runtime{ProjectID: s.ProjectID, MachineID: s.MachineID, MachineGeneration: s.Generation, AssignmentID: s.AssignmentID, AssignmentEpoch: s.AssignmentEpoch, NodeID: s.NodeID, NodeGenerationSHA256: s.NodeGenerationSHA256, StartOperationID: s.StartOperationID, StartCommandSHA256: s.StartCommandSHA256, GuestBootID: s.GuestBootID, AgentEpoch: epoch}
}
func warmTarget(c ResumeCommand, epoch string) guestfilestream.Runtime {
	r := warmSource(c.Manifest.Source, epoch)
	r.MachineGeneration = c.Identity.MachineGeneration
	r.AssignmentID = c.Identity.AssignmentID
	r.AssignmentEpoch = c.Identity.AssignmentEpoch
	r.StartOperationID = c.Identity.OperationID
	r.StartCommandSHA256 = c.SHA256()
	r.NodeGenerationSHA256 = c.Identity.NodeGenerationSHA256
	return r
}

// validateWarmGraph uses only protected durable ownership metadata. It does not
// establish artifact readiness or authorize any transfer data operation.
func validateWarmGraph(w guestfilestream.WarmCleanup, g checkpointProjection, owner string) error {
	if w.Validate() != nil || !g.present || len(g.suspends) != len(g.suspended) || len(g.resumes) != len(g.resumed)+len(g.resumeRetired) || len(g.resumeRetirements) != len(g.resumeRetired) || len(g.suspends) != len(g.resumed)+len(g.transitionResumed) || len(g.transitionResumes) != len(g.transitionResumed) || len(g.stops) != 0 || len(g.stopped) != 0 || len(g.recovered) != 0 {
		return ErrRecoveryRequired
	}
	edges := map[string]guestfilestream.WarmCleanupHop{}
	targets := map[string]bool{}
	sourceExits := map[string]checkpoint.ExitProof{}
	accounted := map[string]bool{}
	for id, r := range g.suspended {
		if o, typed := g.transitionOwners[id]; typed {
			hop, err := transitionWarmHop(w, g, r, o, owner)
			if err != nil {
				return err
			}
			if _, exists := edges[hop.Source.StartOperationID]; exists || targets[hop.Target.StartOperationID] || accounted[o.Resume.OperationID] {
				return ErrRecoveryRequired
			}
			accounted[o.Resume.OperationID] = true
			for _, prior := range o.PriorOwnership.RetiredAttempts {
				if accounted[prior.Resume.OperationID] {
					return ErrRecoveryRequired
				}
				accounted[prior.Resume.OperationID] = true
			}
			sourceExits[hop.Source.StartOperationID] = r.SourceExit
			edges[hop.Source.StartOperationID] = hop
			targets[hop.Target.StartOperationID] = true
			continue
		}
		o := g.owners[id]
		if r.Manifest.Source.DiskOwnerOperationID != owner || o.SourceExit == nil || *o.SourceExit != r.SourceExit || o.Resume == nil || o.Runtime == nil {
			return ErrRecoveryRequired
		}
		resumed, ok := g.resumed[o.Resume.OperationID]
		if !ok || !resumed.ValidFor(resumed.Command) || resumed.Command.ResumeIdentity() != *o.Resume || resumed.Runtime != *o.Runtime || resumed.Command.ManifestSHA256 != r.Manifest.SHA256() {
			return ErrRecoveryRequired
		}
		if intent, exists := g.resumes[o.Resume.OperationID]; !exists || intent.SHA256() != resumed.Command.SHA256() || accounted[o.Resume.OperationID] {
			return ErrRecoveryRequired
		}
		accounted[o.Resume.OperationID] = true
		if len(o.RetiredAttempts) > 0 && (!o.ValidFor(r.Manifest) || resumed.Command.RetryOwnership == nil || !reflect.DeepEqual(o.RetiredAttempts, resumed.Command.RetryOwnership.RetiredAttempts)) {
			return ErrRecoveryRequired
		}
		for _, prior := range o.RetiredAttempts {
			id := prior.Resume.OperationID
			proof, ok := g.resumeRetired[id]
			intent, hasIntent := g.resumeRetirements[id]
			resume, hasResume := g.resumes[id]
			_, launched := g.resumed[id]
			if !ok || !hasIntent || !hasResume || launched || accounted[id] || !proof.ValidFor(intent) || proof.StoreRetirement() != prior || resume.SHA256() != proof.Command.Resume.SHA256() || proof.Command.Resume.ManifestSHA256 != r.Manifest.SHA256() {
				return ErrRecoveryRequired
			}
			accounted[id] = true
		}
		if resumed.Runtime.OperationID == w.Target.StartOperationID {
			if o.ResumeExit != nil || o.Phase != "resume_running" {
				return ErrRecoveryRequired
			}
		} else {
			exit, ok := g.exited[resumed.Runtime.OperationID]
			if !ok || o.ResumeExit == nil || exit != *o.ResumeExit || o.Phase != "resume_exited" {
				return ErrRecoveryRequired
			}
		}
		hop := guestfilestream.WarmCleanupHop{RetiredAttempts: o.RetiredAttempts, Source: warmSource(r.Manifest.Source, w.Command.AgentEpoch), Target: warmTarget(resumed.Command, w.Command.AgentEpoch), CheckpointID: r.Manifest.CheckpointID, ManifestSHA256: r.Manifest.SHA256()}
		if _, ok := edges[hop.Source.StartOperationID]; ok || targets[hop.Target.StartOperationID] {
			return ErrRecoveryRequired
		}
		sourceExits[hop.Source.StartOperationID] = r.SourceExit
		edges[hop.Source.StartOperationID] = hop
		targets[hop.Target.StartOperationID] = true
	}
	if len(accounted) != len(g.resumes)+len(g.transitionResumes) {
		return ErrRecoveryRequired
	}
	// Every retained edge must belong to this single warm lineage, including any
	// predecessors before the transfer's original generation. No cold ancestry.
	cursor := owner
	var previous *guestfilestream.WarmCleanupHop
	seen := map[string]bool{}
	for len(seen) < len(edges) {
		h, ok := edges[cursor]
		if !ok || seen[cursor] {
			return ErrRecoveryRequired
		}
		if previous != nil && (previous.Target != h.Source || g.exited[h.Source.StartOperationID] != sourceExits[h.Source.StartOperationID]) {
			return ErrRecoveryRequired
		}
		seen[cursor] = true
		previous = &h
		cursor = h.Target.StartOperationID
	}
	if cursor != w.Target.StartOperationID {
		return ErrRecoveryRequired
	}
	for _, want := range w.Chain {
		got, ok := edges[want.Source.StartOperationID]
		if !ok || !reflect.DeepEqual(got, want) {
			return ErrProfileConflict
		}
	}
	return nil
}

func warmScope(op string) string {
	if op == "release" {
		return executiongrant.FileStreamWarmReleaseScope
	}
	if op == "lookup" {
		return executiongrant.FileStreamWarmLookupScope
	}
	return ""
}

func (f *PersistentFleet) FileStreamWarmCleanup(ctx context.Context, op string, w guestfilestream.WarmCleanup, g executiongrant.Grant, public string) (guestfilestream.Status, error) {
	var zero guestfilestream.Status
	if warmScope(op) == "" || executiongrant.VerifyFileStreamWarmFor(public, g, warmScope(op), w, time.Now().UTC()) != nil {
		return zero, ErrInvalid
	}
	f.mu.Lock()
	m, old, e := f.lookup(w.Command.StartOperationID)
	if e != nil {
		f.mu.Unlock()
		return zero, e
	}
	current, entry, e := f.lookup(w.Target.StartOperationID)
	if e != nil || m != current || old.Owner != entry.Owner || old.CommandSHA256 != w.Command.StartCommandSHA256 || entry.CommandSHA256 != w.Target.StartCommandSHA256 {
		f.mu.Unlock()
		return zero, ErrProfileConflict
	}
	work, finish, e := f.beginCheckpointLocked(ctx, old.Owner)
	f.mu.Unlock()
	if e != nil {
		return zero, e
	}
	defer finish()
	return m.fileStreamWarmCleanup(work, op, w, g, public, old.Owner)
}
func (m *PersistentManager) fileStreamWarmCleanup(ctx context.Context, op string, w guestfilestream.WarmCleanup, g executiongrant.Grant, public, owner string) (guestfilestream.Status, error) {
	var zero guestfilestream.Status
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.ctx.Err() != nil || m.lock == nil || m.session == nil || m.active.State != "running" || m.active.OperationID != w.Target.StartOperationID || m.active.CommandSHA256 != w.Target.StartCommandSHA256 || m.active.GuestBootID != w.Target.GuestBootID {
		return zero, ErrProfileConflict
	}
	if m.fileStream != nil {
		select {
		case <-m.fileStream.Done():
			m.fileStream = nil
		default:
			return zero, ErrBusy
		}
	}
	if m.fileStreamCall != nil {
		select {
		case <-m.fileStreamCall.done:
		default:
			return zero, ErrBusy
		}
	}
	graph, e := readCheckpointAccountingProjection(ctx, m.p)
	if e != nil {
		return zero, e
	}
	if e = validateWarmGraph(w, graph, owner); e != nil {
		return zero, e
	}
	if _, e = m.inspectLocked(ctx); e != nil {
		return zero, e
	}
	backend, ok := m.session.(fileStreamBackend)
	if !ok {
		return zero, ErrInvalid
	}
	runtimeBackend, ok := m.session.(interface {
		CheckpointRuntimeIdentity(context.Context) (checkpoint.RuntimeIdentity, error)
	})
	if !ok {
		return zero, ErrInvalid
	}
	actual, e := runtimeBackend.CheckpointRuntimeIdentity(ctx)
	if e != nil || !warmRuntimeMatches(graph, w.Target.StartOperationID, actual) {
		return zero, ErrRecoveryRequired
	}
	return exchangeWarmCleanup(ctx, m.ctx, backend, op, w, g, public)
}

func exchangeWarmCleanup(ctx, managerContext context.Context, backend fileStreamBackend, op string, w guestfilestream.WarmCleanup, g executiongrant.Grant, public string) (guestfilestream.Status, error) {
	var zero guestfilestream.Status
	call, cancel := context.WithDeadline(ctx, g.Payload.ExpiresAt)
	defer cancel()
	stop := context.AfterFunc(managerContext, cancel)
	defer stop()
	nonce := make([]byte, 16)
	if _, e := rand.Read(nonce); e != nil {
		return zero, e
	}
	r := w.Target
	r.GuestBootID = ""
	r.AgentEpoch = ""
	discovery := guestfilestream.Discovery{Version: guestfilestream.Version, TransferID: w.Command.TransferID, ChallengeID: hex.EncodeToString(nonce), Runtime: r}
	conn, response, e := fileStreamExchange(call, backend, guestfilestreambridge.Request{Version: guestfilestream.Version, Operation: "discover", Discovery: &discovery, ExpiresAt: g.Payload.ExpiresAt})
	if e != nil {
		return zero, e
	}
	conn.Close()
	if response.Discovery == nil || response.Discovery.GuestBootID != w.Target.GuestBootID || response.Discovery.AgentEpoch != w.Target.AgentEpoch {
		return zero, ErrProfileConflict
	}
	if executiongrant.VerifyFileStreamWarmFor(public, g, warmScope(op), w, time.Now().UTC()) != nil {
		return zero, ErrInvalid
	}
	conn, response, e = fileStreamExchange(call, backend, guestfilestreambridge.Request{Version: guestfilestream.Version, Operation: op, Command: &w.Command, ExpiresAt: g.Payload.ExpiresAt})
	if e != nil {
		return zero, e
	}
	conn.Close()
	if response.Status == nil || !response.Status.ValidFor(w.Command) || executiongrant.VerifyFileStreamWarmFor(public, g, warmScope(op), w, time.Now().UTC()) != nil {
		return zero, ErrInvalid
	}
	return *response.Status, nil
}

func transitionWarmHop(w guestfilestream.WarmCleanup, g checkpointProjection, s SuspendResult, o checkpoint.TransitionOwnership, owner string) (guestfilestream.WarmCleanupHop, error) {
	var zero guestfilestream.WarmCleanupHop
	if w.Version != 2 || s.Manifest.Source.DiskOwnerOperationID != owner || !o.ValidFor(s.Manifest) || o.Runtime == nil || o.PriorOwnership.SourceExit == nil || *o.PriorOwnership.SourceExit != s.SourceExit {
		return zero, ErrRecoveryRequired
	}
	r, ok := g.transitionResumed[o.Resume.OperationID]
	if !ok || !r.ValidFor(r.Command) || r.Command.ResumeIdentity() != o.Resume || r.Runtime != *o.Runtime || r.Command.ManifestSHA256 != s.Manifest.SHA256() || g.transitionResumes[o.Resume.OperationID].SHA256() != r.Command.SHA256() {
		return zero, ErrRecoveryRequired
	}
	for _, prior := range o.PriorOwnership.RetiredAttempts {
		id := prior.Resume.OperationID
		result, ok := g.resumeRetired[id]
		intent, hasIntent := g.resumeRetirements[id]
		resume, hasResume := g.resumes[id]
		if !ok || !hasIntent || !hasResume || !result.ValidFor(intent) || result.StoreRetirement() != prior || resume.SHA256() != result.Command.Resume.SHA256() || result.Command.Resume.ManifestSHA256 != s.Manifest.SHA256() {
			return zero, ErrRecoveryRequired
		}
		if _, launched := g.resumed[id]; launched {
			return zero, ErrRecoveryRequired
		}
	}
	if o.Resume.OperationID == w.Target.StartOperationID {
		if o.Phase != "transition_running" || o.ResumeExit != nil {
			return zero, ErrRecoveryRequired
		}
	} else {
		proof, ok := g.exited[o.Resume.OperationID]
		if !ok || o.Phase != "transition_exited" || o.ResumeExit == nil || proof != *o.ResumeExit {
			return zero, ErrRecoveryRequired
		}
	}
	target := warmSource(s.Manifest.Source, w.Command.AgentEpoch)
	target.MachineGeneration = o.Resume.MachineGeneration
	target.AssignmentID = o.Resume.AssignmentID
	target.AssignmentEpoch = o.Resume.AssignmentEpoch
	target.StartOperationID = o.Resume.OperationID
	target.StartCommandSHA256 = o.Resume.CommandSHA256
	target.NodeGenerationSHA256 = o.Resume.NodeGenerationSHA256
	return guestfilestream.WarmCleanupHop{Transition: &guestfilestream.WarmTransition{Manifest: s.Manifest, Ownership: o}, RetiredAttempts: o.PriorOwnership.RetiredAttempts, Source: warmSource(s.Manifest.Source, w.Command.AgentEpoch), Target: target, CheckpointID: s.Manifest.CheckpointID, ManifestSHA256: s.Manifest.SHA256()}, nil
}

func warmRuntimeMatches(g checkpointProjection, id string, actual checkpoint.RuntimeIdentity) bool {
	if r, typed := g.transitionResumed[id]; typed {
		return r.ValidFor(r.Command) && r.Command.Identity.OperationID == id && r.Runtime == actual
	}
	r, ok := g.resumed[id]
	return ok && r.ValidFor(r.Command) && r.Command.Identity.OperationID == id && r.Runtime == actual
}
