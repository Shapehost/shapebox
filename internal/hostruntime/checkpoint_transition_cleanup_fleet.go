package hostruntime

import "context"

func (f *PersistentFleet) CleanupTransitionCheckpoint(ctx context.Context, c TransitionCleanupCommand) (TransitionCleanupResult, error) {
	var zero TransitionCleanupResult
	if !c.Valid() {
		return zero, ErrInvalid
	}
	f.mu.Lock()
	m, entry, err := f.checkpointSourceLocked(c.StartOperationID, c.StartCommandSHA256, c.DiskOwnerOperationID)
	if err != nil {
		f.mu.Unlock()
		return zero, err
	}
	call, done, err := f.beginCheckpointLocked(ctx, entry.Owner)
	f.mu.Unlock()
	if err != nil {
		return zero, err
	}
	defer done()
	return m.CleanupTransitionCheckpoint(call, c)
}
func (f *PersistentFleet) LookupTransitionCheckpointCleanup(ctx context.Context, c TransitionCleanupCommand) (TransitionCleanupResult, bool, error) {
	var zero TransitionCleanupResult
	if !c.Valid() {
		return zero, false, ErrInvalid
	}
	f.mu.Lock()
	m, entry, err := f.checkpointSourceLocked(c.StartOperationID, c.StartCommandSHA256, c.DiskOwnerOperationID)
	if err == nil && f.checkpointActivities[entry.Owner] != nil {
		err = ErrBusy
	}
	f.mu.Unlock()
	if err != nil {
		return zero, false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	g, err := readCheckpointAccountingProjection(ctx, m.p)
	if err != nil {
		return zero, false, err
	}
	if !transitionCleanupMatches(c, profileHash(m.p), g) {
		return zero, false, ErrRecoveryRequired
	}
	result, found, err := transitionCleanupCompleted(m.p, g)
	if found && !result.ValidFor(c) {
		return zero, false, ErrProfileConflict
	}
	return result, found, err
}
func (f *PersistentFleet) CollectTransitionCheckpoint(ctx context.Context, c TransitionCollectCommand) (TransitionCollectResult, error) {
	var zero TransitionCollectResult
	if !c.Valid() {
		return zero, ErrInvalid
	}
	source := c.Successor.Manifest.Source
	f.mu.Lock()
	m, entry, err := f.checkpointSourceLocked(source.StartOperationID, source.StartCommandSHA256, source.DiskOwnerOperationID)
	if err != nil {
		f.mu.Unlock()
		return zero, err
	}
	call, done, err := f.beginCheckpointLocked(ctx, entry.Owner)
	f.mu.Unlock()
	if err != nil {
		return zero, err
	}
	defer done()
	return m.CollectTransitionCheckpoint(call, c)
}
func (f *PersistentFleet) LookupTransitionCheckpointCollect(ctx context.Context, c TransitionCollectCommand) (TransitionCollectResult, bool, error) {
	var zero TransitionCollectResult
	if !c.Valid() {
		return zero, false, ErrInvalid
	}
	source := c.Successor.Manifest.Source
	f.mu.Lock()
	m, entry, err := f.checkpointSourceLocked(source.StartOperationID, source.StartCommandSHA256, source.DiskOwnerOperationID)
	if err == nil && f.checkpointActivities[entry.Owner] != nil {
		err = ErrBusy
	}
	f.mu.Unlock()
	if err != nil {
		return zero, false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	g, err := readCheckpointAccountingProjection(ctx, m.p)
	if err != nil {
		return zero, false, err
	}
	if !transitionCollectMatches(c, profileHash(m.p), g) {
		return zero, false, ErrRecoveryRequired
	}
	return readTransitionCollected(ctx, m.p, c)
}
