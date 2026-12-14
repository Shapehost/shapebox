package hostruntime_test

import (
	"errors"
	"os"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/serviceinstall"
)

func TestDeletedSnapshotDrain(t *testing.T) {
	root, receipt := hostruntime.DeletedPairDrainFixture(t)
	profile := hostruntime.Profile{Workspace: root}
	if err := serviceinstall.VerifyRuntimeWorkspaceDrained(t.Context(), profile); err != nil {
		t.Fatal("complete deleted snapshot refused", err)
	}
	if err := os.Remove(receipt); err != nil {
		t.Fatal(err)
	}
	if err := serviceinstall.VerifyRuntimeWorkspaceDrained(t.Context(), profile); !errors.Is(err, serviceinstall.ErrUpgradeRuntimeNotDrained) {
		t.Fatal("missing deletion receipt", err)
	}
}
