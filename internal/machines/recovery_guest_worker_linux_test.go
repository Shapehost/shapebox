//go:build integration && ops19lab && linux && amd64

package machines_test

import (
	"testing"

	"github.com/shapehost/shapebox/internal/machines"
)

func TestScheduledFencedGuestDisks(t *testing.T) {
	machines.CheckScheduledFencedGuestDisks(t, recoveryWorker)
}
