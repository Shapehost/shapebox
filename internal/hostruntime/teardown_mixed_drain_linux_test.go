package hostruntime_test

import (
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/serviceinstall"
)

func TestTeardownMixedDrain(t *testing.T) {
	q := hostruntime.MixedTeardownFixture(t)
	if err := serviceinstall.VerifyRuntimeWorkspaceDrained(t.Context(), q.FleetProfile); err != nil {
		t.Fatal("mixed drain", err)
	}
}
