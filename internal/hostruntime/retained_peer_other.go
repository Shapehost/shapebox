//go:build !linux

package hostruntime

import "context"

func (f *PersistentFleet) LookupRetainedStopped(context.Context, string, string) (PersistentStatus, error) {
	return PersistentStatus{}, ErrRecoveryRequired
}
func (f *PersistentFleet) DeleteRetainedStopped(context.Context, string, string, string) (DeleteReceipt, error) {
	return DeleteReceipt{}, ErrRecoveryRequired
}
