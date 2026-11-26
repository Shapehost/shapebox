//go:build !linux

package hostruntime

func observeAncestorMemory() (ancestorMemory, error) { return ancestorMemory{}, ErrRecoveryRequired }
