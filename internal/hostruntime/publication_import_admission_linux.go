//go:build linux

package hostruntime

// Admission records retain their existing wire format and immutable comparison.
// A process crash exposes either no record or complete JSON, never a named
// partially written reservation/intent. Legacy malformed records remain held.
func publicationAdmissionWrite(dir, name string, value any) error {
	return publicationAtomicWrite(dir, name, value, nil)
}
