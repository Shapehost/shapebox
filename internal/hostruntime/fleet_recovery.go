package hostruntime

import "context"

func (f *PersistentFleet) RecoverStopped(ctx context.Context, r RecoveryRequest) (RecoveryReceipt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !r.Valid() {
		return RecoveryReceipt{}, ErrInvalid
	}
	if f.closed {
		return RecoveryReceipt{}, ErrRecoveryRequired
	}
	m, v, e := f.lookup(r.OperationID)
	if e != nil {
		return RecoveryReceipt{}, e
	}
	if v.CommandSHA256 != r.CommandSHA256 || v.ProfileSHA256 != profileHash(f.p) {
		return RecoveryReceipt{}, ErrProfileConflict
	}
	if e = f.acquireRuntime(); e != nil {
		return RecoveryReceipt{}, e
	}
	// Any failure retains the runtime reservation. Success may release compute;
	// immutable routing and retained disk journals continue charging disk quota.
	receipt, e := m.RecoverStopped(ctx, r)
	if e == nil {
		f.releaseIdle()
	}
	return receipt, e
}
