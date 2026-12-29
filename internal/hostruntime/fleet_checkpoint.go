package hostruntime

import (
	"context"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

type fleetCheckpointActivity struct {
	suspendID string
	diskMiB   int64
	cancel    context.CancelFunc
	done      chan struct{}
}

func (f *PersistentFleet) beginCheckpointLocked(ctx context.Context, owner string) (context.Context, func(), error) {
	if f.closed || ctx.Err() != nil {
		return nil, nil, ErrBusy
	}
	if f.checkpointActivities == nil {
		f.checkpointActivities = map[string]*fleetCheckpointActivity{}
	}
	if f.checkpointActivities[owner] != nil {
		return nil, nil, ErrBusy
	}
	work, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(f.ctx, cancel)
	a := &fleetCheckpointActivity{cancel: cancel, done: make(chan struct{})}
	f.checkpointActivities[owner] = a
	return work, func() {
		cancel()
		stop()
		f.mu.Lock()
		delete(f.checkpointActivities, owner)
		close(a.done)
		f.releaseIdle()
		f.mu.Unlock()
	}, nil
}
func (f *PersistentFleet) checkpointSourceLocked(id, hash, owner string) (*PersistentManager, fleetEntry, error) {
	m, v, e := f.lookup(id)
	if e != nil {
		return nil, v, e
	}
	if v.CommandSHA256 != hash || v.Owner != owner {
		return nil, v, ErrProfileConflict
	}
	return m, v, nil
}
func (f *PersistentFleet) DiscoverCheckpoint(ctx context.Context, d CheckpointDiscovery) (CheckpointDiscoveryResult, error) {
	var z CheckpointDiscoveryResult
	if !d.Valid() {
		return z, ErrInvalid
	}
	f.mu.Lock()
	m, v, e := f.checkpointSourceLocked(d.Source.StartOperationID, d.Source.StartCommandSHA256, d.Source.DiskOwnerOperationID)
	if e != nil {
		f.mu.Unlock()
		return z, e
	}
	work, done, e := f.beginCheckpointLocked(ctx, v.Owner)
	f.mu.Unlock()
	if e != nil {
		return z, e
	}
	defer done()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.session == nil || m.active.State != "running" || m.active.OperationID != d.Source.StartOperationID || m.active.CommandSHA256 != d.Source.StartCommandSHA256 || m.active.GuestBootID != d.Source.GuestBootID || profileHash(m.p) != d.Source.ProfileSHA256 || m.p.RuntimeShape() != d.Resources {
		return z, ErrProfileConflict
	}
	if e = checkColdOrigin(work, m.p.Workspace, profileHash(m.p), d.ColdOrigin); e != nil {
		return z, e
	}
	if _, e = m.session.Inspect(work); e != nil {
		return z, e
	}
	compatibility, e := CurrentCheckpointCompatibility(work, m.p)
	if e != nil {
		return z, e
	}
	network, e := checkpointBackendNetwork(work, m.session, m.p)
	if e != nil {
		return z, e
	}
	z = CheckpointDiscoveryResult{Network: network, Version: 1, Discovery: d, RequestSHA256: d.SHA256(), Compatibility: compatibility, ProfileSHA256: profileHash(m.p), GuestBootID: m.active.GuestBootID, ObservedAt: time.Now().UTC()}
	if !z.ValidFor(d) {
		return CheckpointDiscoveryResult{}, ErrInvalid
	}
	return z, nil
}
func (f *PersistentFleet) Suspend(ctx context.Context, c SuspendCommand) (SuspendResult, error) {
	var z SuspendResult
	if !c.Valid() {
		return z, ErrInvalid
	}
	f.mu.Lock()
	m, v, e := f.checkpointSourceLocked(c.Source.StartOperationID, c.Source.StartCommandSHA256, c.Source.DiskOwnerOperationID)
	if e != nil {
		f.mu.Unlock()
		return z, e
	}
	if f.checkpointActivities[v.Owner] != nil {
		f.mu.Unlock()
		return z, ErrBusy
	}
	if old, found, err := m.LookupSuspend(ctx, c); err != nil || found {
		f.mu.Unlock()
		return old, err
	}
	entries, e := f.entries()
	if e == nil {
		var resources fleetResources
		_, _, resources, e = f.resourceUsage(entries)
		if e == nil {
			resources.DiskMiB += 2 * (c.Resources.MemoryMiB + c.Resources.DiskMiB + 64)
			if !resources.fits(f.limits) {
				e = ErrBusy
			} else {
				e = f.qualificationResourceCapacity(resources.MemoryMiB, resources.DiskMiB)
			}
		}
	}
	if e != nil {
		f.mu.Unlock()
		return z, e
	}
	work, done, e := f.beginCheckpointLocked(ctx, v.Owner)
	if e == nil {
		f.checkpointActivities[v.Owner].suspendID = c.Source.SuspendOperationID
		f.checkpointActivities[v.Owner].diskMiB = 2 * (c.Resources.MemoryMiB + c.Resources.DiskMiB + 64)
	}
	f.mu.Unlock()
	if e != nil {
		return z, e
	}
	defer done()
	return m.Suspend(work, c)
}
func (f *PersistentFleet) LookupSuspend(ctx context.Context, c SuspendCommand) (SuspendResult, bool, error) {
	if !c.Valid() {
		return SuspendResult{}, false, ErrInvalid
	}
	f.mu.Lock()
	m, v, e := f.checkpointSourceLocked(c.Source.StartOperationID, c.Source.StartCommandSHA256, c.Source.DiskOwnerOperationID)
	if e == nil && f.checkpointActivities[v.Owner] != nil {
		e = ErrBusy
	}
	f.mu.Unlock()
	if e != nil {
		return SuspendResult{}, false, e
	}
	return m.LookupSuspend(ctx, c)
}

// warmResumeRoute preserves the existing disk owner. RestoreManifestSHA256 is
// reserved for imported restore ownership and is intentionally absent on a warm alias.
func warmResumeRoute(source fleetEntry, c ResumeCommand) fleetEntry {
	want := source
	want.OperationID = c.Identity.OperationID
	want.CommandSHA256 = c.SHA256()
	want.RestoreManifestSHA256 = ""
	return want
}

func (f *PersistentFleet) Resume(ctx context.Context, c ResumeCommand) (ResumeResult, error) {
	return f.resume(ctx, c, CurrentCheckpointCompatibility)
}
func (f *PersistentFleet) resume(ctx context.Context, c ResumeCommand, observe func(context.Context, Profile) (checkpoint.Compatibility, error)) (out ResumeResult, failure error) {
	stage := "fleet_validation"
	defer func() { failure = checkpointResumeFailure(stage, failure) }()
	var z ResumeResult
	if !c.Valid() {
		return z, ErrInvalid
	}
	f.mu.Lock()
	source := c.Manifest.Source
	stage = "fleet_source"
	m, v, e := f.checkpointSourceLocked(source.StartOperationID, source.StartCommandSHA256, source.DiskOwnerOperationID)
	if e != nil {
		f.mu.Unlock()
		return z, e
	}
	if f.checkpointActivities[v.Owner] != nil {
		f.mu.Unlock()
		return z, ErrBusy
	}
	stage = "fleet_lookup"
	if old, found, err := m.LookupResume(ctx, c); err != nil || found {
		f.mu.Unlock()
		return old, err
	}
	stage = "fleet_profile"
	if c.ProfileSHA256 != profileHash(m.p) {
		f.mu.Unlock()
		return z, ErrProfileConflict
	}
	stage = "fleet_entries"
	entries, e := f.entries()
	if e != nil {
		f.mu.Unlock()
		return z, e
	}
	want := warmResumeRoute(v, c)
	if _, e = f.routeIdentityAt(nil, entries, want.OperationID); e != nil {
		f.mu.Unlock()
		return z, e
	}
	existing, exists := entries[want.OperationID]
	if exists && !sameFleetEntry(existing, want) {
		f.mu.Unlock()
		return z, ErrProfileConflict
	}
	if !exists {
		// W3: LookupResume above already returned the owner's replay. A
		// retired alias without one is a conflict, never a new alias.
		if e = f.refuseRetiredRouteReuse(entries, want.OperationID); e != nil {
			f.mu.Unlock()
			return z, e
		}
	}
	stage = "fleet_capacity"
	_, _, resources, e := f.resourceUsage(entries)
	if e == nil {
		// An exact preexisting route already reserves the same pending launch.
		if !exists {
			resources.VCPUs += c.Manifest.Resources.VCPUs
			resources.MemoryMiB += c.Manifest.Resources.MemoryBudgetMiB()
			resources.DiskMiB += c.Manifest.Resources.MemoryMiB + c.Manifest.Resources.DiskMiB + 64
		}
		if !resources.fits(f.limits) {
			e = ErrBusy
		} else {
			e = f.qualificationResourceCapacity(resources.MemoryMiB, resources.DiskMiB)
		}
	}
	if e == nil {
		stage = "fleet_runtime"
		e = f.acquireRuntime()
	}
	if e != nil {
		f.mu.Unlock()
		return z, e
	}
	// The immutable alias is a resource reservation before ClaimResume or launch.
	stage = "fleet_alias"
	if !exists {
		e = f.rootHistoryAdmission()
	}
	if !exists && e == nil {
		e = f.writeRoute(want.OperationID, want)
	}
	if e != nil {
		f.mu.Unlock()
		return z, e
	}
	stage = "fleet_activity"
	work, done, e := f.beginCheckpointLocked(ctx, v.Owner)
	f.mu.Unlock()
	if e != nil {
		return z, e
	}
	defer done()
	return m.resume(work, c, observe)
}
func (f *PersistentFleet) LookupResume(ctx context.Context, c ResumeCommand) (ResumeResult, bool, error) {
	if !c.Valid() {
		return ResumeResult{}, false, ErrInvalid
	}
	f.mu.Lock()
	m, v, e := f.checkpointSourceLocked(c.Manifest.Source.StartOperationID, c.Manifest.Source.StartCommandSHA256, c.Manifest.Source.DiskOwnerOperationID)
	if e == nil && f.checkpointActivities[v.Owner] != nil {
		e = ErrBusy
	}
	f.mu.Unlock()
	if e != nil {
		return ResumeResult{}, false, e
	}
	return m.LookupResume(ctx, c)
}

// checkpointRoutePending reserves compute for a route persisted before the
// independent resume claim/intent. It is never evidence that a VM was launched.
func checkpointRoutePending(v fleetEntry, g checkpointProjection) bool {
	if a, ok := g.transitionAuthorizations[v.OperationID]; ok && a.Execution.Request.Command.SHA256() == v.CommandSHA256 {
		return false
	}
	if c, ok := g.transitionResumes[v.OperationID]; ok && c.SHA256() == v.CommandSHA256 {
		return false
	}
	if r, ok := g.aborted[v.OperationID]; ok && r.Command.Resume.SHA256() == v.CommandSHA256 {
		return false
	}
	// CKP-10 S2: a damage-fenced resume never runs; its route is settled.
	if r, ok := g.damageFenced[v.OperationID]; ok && r.Command.Resume().SHA256() == v.CommandSHA256 {
		return false
	}
	if v.OperationID == v.Owner {
		return false
	}
	if _, ok := g.resumes[v.OperationID]; ok {
		return false
	}
	for _, c := range g.suspends {
		if c.Source.StartOperationID == v.OperationID {
			return false
		}
	}
	return true
}
