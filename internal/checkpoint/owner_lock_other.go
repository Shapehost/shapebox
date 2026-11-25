//go:build !linux

package checkpoint

// exclusiveFlockHeld has no kernel lock-owner record to read off Linux, so the
// owner lock cannot be proven and every mutation fails closed. The persistent
// runtime that owns checkpoint stores requires Linux.
func exclusiveFlockHeld(int, uint64) bool { return false }
