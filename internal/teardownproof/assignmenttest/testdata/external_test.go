// The node imports machines indirectly. Bridge the packages from an
// external test, keeping the responder and its synthetic keys test-only.
package machines_test

import (
	"testing"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/nodeteardown"
)

func TestAssignmentWitnessLoopback(t *testing.T) {
	machines.RunAssignmentWitnessLoopback(t, nodeteardown.AssignmentLoopbackReader)
}
