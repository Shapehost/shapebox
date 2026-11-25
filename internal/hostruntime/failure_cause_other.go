//go:build !linux

package hostruntime

import "syscall"

// The helper runs on Linux only; elsewhere errno numbers are not projected.
func errnoName(syscall.Errno) string { return "" }
