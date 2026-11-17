//go:build !linux

package hostruntime

import "testing"

func transitionPredecessorTreeFixture(t *testing.T, p Profile, id string) ([]resumeRetirementObject, int64) {
	t.Helper()
	t.Skip("requires Linux protected inventory")
	return nil, 0
}
