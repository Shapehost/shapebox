package hostruntime

import (
	"strings"
	"testing"
	"time"
)

func TestTransitionCleanupDeliveryBindsCompleteCommandAndExpiry(t *testing.T) {
	collect, _ := transitionCollectFixture(t)
	resume := collect.Resume.Command
	c := TransitionCleanupCommand{Version: 1, OperationID: strings.Repeat("e", 32), NodeGenerationSHA256: resume.Identity.NodeGenerationSHA256, MachineID: resume.Manifest.Source.MachineID, NodeID: resume.Manifest.Source.NodeID, StartOperationID: resume.Identity.OperationID, StartCommandSHA256: resume.SHA256(), DiskOwnerOperationID: resume.Manifest.Source.DiskOwnerOperationID, ProfileSHA256: resume.ProfileSHA256, Checkpoints: []CheckpointPin{{resume.Manifest.CheckpointID, resume.ManifestSHA256}}, Transitions: []TransitionCleanupEdge{{Resume: resume, Ownership: collect.ExpectedOwnership}}, ResumeDisposals: collect.PriorDisposals, IssuedAt: collect.IssuedAt}

	e := TransitionCleanupExecution{Version: 1, Command: c, DeliveryID: strings.Repeat("a", 32), IssuedAt: c.IssuedAt, ExpiresAt: c.IssuedAt.Add(30 * time.Second)}
	if !e.Valid() || e.SHA256() == "" {
		t.Fatal("delivery")
	}
	bad := e
	bad.ExpiresAt = bad.ExpiresAt.Add(time.Nanosecond)
	if bad.Valid() {
		t.Fatal("extended grant interval")
	}
	bad = e
	bad.Command.Transitions = nil
	if bad.Valid() {
		t.Fatal("missing complete terminal lineage")
	}
	bad = e
	bad.DeliveryID = strings.Repeat("b", 32)
	if bad.SHA256() == e.SHA256() {
		t.Fatal("different immutable delivery aliases")
	}
}
