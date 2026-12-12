//go:build linux

package hostruntime

import "os"

// Admission records retain their existing wire format and immutable comparison.
// A process crash exposes either no record or complete JSON, never a named
// partially written reservation/intent. Legacy malformed records remain held.
// The record is read, created and fsynced below the directory descriptor dir
// (SEC-90 slice 5e).
func publicationAdmissionWriteAt(dir *os.File, name string, value any) error {
	return publicationAtomicWriteAt(dir, name, value, nil)
}
