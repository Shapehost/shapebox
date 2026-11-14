package machines

import "testing"

func TestSnapshotRecoveryStateEligibilityNeverImpliesDurability(t *testing.T) {
	v := SnapshotRecoveryItem{LocalAvailable: true, TransferReferences: 1}
	actions := snapshotRecoveryActions(v, PublicationBackend{})
	if !actions["restore"].Eligible || actions["delete"].Eligible || actions["publish"].Eligible || actions["delete"].Reason == "" {
		t.Fatal(actions)
	}
	v.LocalAvailable = false
	actions = snapshotRecoveryActions(v, PublicationBackend{})
	for name, a := range actions {
		if a.Eligible || a.Reason == "" {
			t.Fatal(name, a)
		}
	}
}
