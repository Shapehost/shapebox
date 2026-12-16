//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"testing"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

// Exercise the same pending capture through the node poll and authorization.
// The running incarnation and the original disk owner can be different.
func verifySnapshotCaptureDelivery(t *testing.T, s *Store, ctx context.Context, cert *x509.Certificate, source Command, pair Snapshot) {
	t.Helper()
	next, err := s.NextSnapshot(ctx, cert)
	if err != nil || next == nil || next.Action != "create" || next.SnapshotID != pair.ID || next.OperationID != pair.CreateOperationID ||
		next.Command.SourceMachineID != source.MachineID || next.NodeID != source.NodeID || next.CommandSHA256 != pair.Command.SHA256() || next.Command.SHA256() != next.CommandSHA256 ||
		next.Command.SourceStartOperationID != source.OperationID || next.Command.SourceStartCommandSHA256 != source.SHA256() ||
		next.Command.SourceGeneration != source.Generation || next.Command.SourceAssignmentID != source.AssignmentID || next.Command.SourceAssignmentEpoch != source.Epoch {
		t.Fatal("capture delivery for", source.Action, err)
	}
	a, err := s.AuthorizeSnapshot(ctx, cert, next.OperationID, next.CommandSHA256)
	if err != nil {
		t.Fatal("authorize capture for", source.Action, err)
	}
	// Grant time is the database clock, which can differ from the test host.
	if err = executiongrant.VerifySnapshotFor(s.signer.PublicKey(), a.Grant, executiongrant.SnapshotCreateScope, next.CommandSHA256, source.NodeID, source.NodeGeneration, next.OperationID, a.Grant.Payload.IssuedAt); err != nil {
		t.Fatal("capture grant for", source.Action, err)
	}
}

// Both restore paths create independent disks. Their own clean stops can
// support new local snapshots without inheriting the original disk owner.
func TestSnapshotCaptureAfterRestore(t *testing.T) {
	for _, action := range []string{"machine.restore", "machine.restore.publication"} {
		t.Run(action, func(t *testing.T) {
			s, _, ctx, cert, original, publication, backend := publicationRestoreFixture(t)
			var fork Machine
			var err error
			if action == "machine.restore" {
				fork, _, err = s.RestoreSnapshot(ctx, "operator", "project", original.ID, "fork")
			} else {
				fork, _, err = s.RestorePublication(ctx, "operator", "project", publication.ID, "fork", backend)
			}
			if err != nil {
				t.Fatal("restore", err)
			}
			c, err := s.NextCommand(ctx, cert)
			if err != nil || c == nil || c.Action != action || c.MachineID != fork.ID || c.MachineID == original.SourceMachineID {
				t.Fatal("fork command", err)
			}
			if _, err = s.AckCommand(ctx, cert, c.OperationID, c.SHA256()); err != nil {
				t.Fatal(err)
			}
			if c.PublicationRestore != nil {
				for _, scope := range []string{executiongrant.PublicationRestoreBeginScope, executiongrant.PublicationRestoreWriteScope, executiongrant.PublicationRestoreSealScope} {
					if _, err := s.AuthorizePublicationRestore(ctx, cert, c.OperationID, c.SHA256(), scope, backend); err != nil {
						t.Fatal("import authority", scope, err)
					}
				}
			}
			snapshotStopFixture(t, s, ctx, cert, c, "operator", "project", true)
			pair, replay, err := s.CreateSnapshot(ctx, "operator", "project", fork.ID, "after-fork")
			if err != nil || replay || pair.Command.DiskOwnerOperationID != c.OperationID || pair.Command.StopOperationID == original.Command.StopOperationID {
				t.Fatal("fork capture ownership", err)
			}
			verifySnapshotCaptureDelivery(t, s, ctx, cert, *c, pair)
			got := completeAdmittedSnapshot(t, s, ctx, cert, pair)
			if got.State != "ready" || got.Manifest == nil || got.Manifest.Command.SHA256() != pair.Command.SHA256() || got.ID == original.ID {
				t.Fatal("fork capture identity")
			}
		})
	}
}
