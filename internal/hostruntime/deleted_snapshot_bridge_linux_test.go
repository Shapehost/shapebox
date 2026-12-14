package hostruntime

import "testing"

// DeletedPairDrainFixture exposes the real writer fixture only to the
// external test package, which can import the service drain verifier.
func DeletedPairDrainFixture(t *testing.T) (root, receipt string) {
	t.Helper()
	x := newDeletedPairFixture(t)
	return x.root, x.prefix + ".deleted.json"
}
