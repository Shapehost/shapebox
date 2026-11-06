//go:build linux

package guestprotocol

import (
	"syscall"
	"unsafe"
)

// setRealtime is called only by the guest agent. CLOCK_REALTIME does not modify
// CLOCK_MONOTONIC, which Go uses for in-process execution deadlines.
func setRealtime(value ClockRequest) error {
	ts := syscall.NsecToTimespec(value.UnixSeconds*1000000000 + int64(value.Nanoseconds))
	_, _, errno := syscall.Syscall(syscall.SYS_CLOCK_SETTIME, 0, uintptr(unsafe.Pointer(&ts)), 0)
	if errno != 0 {
		return errno
	}
	return nil
}
