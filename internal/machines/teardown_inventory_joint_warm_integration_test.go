//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// Only the checkpoint commands and synthetic Linux receipts cross the pipe.
// The resume becomes the new head while the create remains the disk owner.
func jointWarmResume(t *testing.T, ctx context.Context, s *Store, cert *x509.Certificate, first Command, send, receive func(any)) Command {
	t.Helper()
	op, replay, err := s.Suspend(ctx, "operator", execProject, first.MachineID, "suspend")
	if err != nil || replay {
		t.Fatal("request suspend", err)
	}
	if _, err := s.AuthorizeCheckpointDiscovery(ctx, cert, op.ID, op.Discovery.SHA256()); err != nil {
		t.Fatal("authorize discovery", err)
	}
	send(op.Discovery)
	var discovered hostruntime.CheckpointDiscoveryResult
	receive(&discovered)
	waitForLinuxTime(t, ctx, "discovery", discovered.ObservedAt)
	suspend, replay, err := s.CompleteCheckpointDiscovery(ctx, cert, discovered)
	if err != nil || replay || suspend.ID != op.ID || suspend.SuspendCommand == nil {
		t.Fatal("complete discovery", err)
	}
	if _, err := s.AuthorizeSuspend(ctx, cert, op.ID, suspend.SuspendCommand.SHA256()); err != nil {
		t.Fatal("authorize suspend", err)
	}
	send(*suspend.SuspendCommand)
	var suspended hostruntime.SuspendResult
	receive(&suspended)
	waitForLinuxTime(t, ctx, "suspend", suspended.CompletedAt)
	if _, replay, err := s.CompleteSuspend(ctx, cert, suspended); err != nil || replay {
		t.Fatal("complete suspend", err)
	}
	resume, replay, err := s.Resume(ctx, "operator", execProject, first.MachineID, "resume")
	if err != nil || replay || resume.ID != op.ID || resume.ResumeCommand == nil {
		t.Fatal("request resume", err)
	}
	head := *resume.ResumeCommand
	if head.Version != 5 || head.Generation != 2 || head.CheckpointResume == nil ||
		head.MachineID != first.MachineID || head.NodeGeneration != first.NodeGeneration ||
		head.PreviousOperationID != first.OperationID || head.PreviousCommandSHA256 != first.SHA256() ||
		head.DiskOwnerOperationID != first.OperationID || head.AssignmentID == first.AssignmentID {
		t.Fatal("resume lost its source or disk owner")
	}
	if _, err := s.AuthorizeResume(ctx, cert, op.ID, head.SHA256()); err != nil {
		t.Fatal("authorize resume", err)
	}
	send(*head.CheckpointResume)
	var resumed hostruntime.ResumeResult
	receive(&resumed)
	waitForLinuxTime(t, ctx, "resume", resumed.CompletedAt)
	if _, replay, err := s.CompleteResume(ctx, cert, resumed); err != nil || replay {
		t.Fatal("complete resume", err)
	}
	return head
}

func jointWarmCleanupDigest(t *testing.T, ctx context.Context, s *Store, cert *x509.Certificate, head Command, send, receive func(any)) string {
	t.Helper()
	op, replay, err := s.DeleteCheckpointMachine(ctx, "operator", execProject, head.MachineID, "cleanup")
	if err != nil || replay || op.ID != head.CheckpointResume.Manifest.CheckpointID || op.CleanupCommand == nil {
		t.Fatal("request checkpoint cleanup", err)
	}
	if _, err := s.AuthorizeCheckpointCleanup(ctx, cert, op.ID, op.CleanupCommand.SHA256()); err != nil {
		t.Fatal("authorize checkpoint cleanup", err)
	}
	send(*op.CleanupCommand)
	var result hostruntime.CheckpointCleanupResult
	receive(&result)
	waitForLinuxTime(t, ctx, "cleanup", result.CompletedAt)
	if _, replay, err := s.CompleteCheckpointCleanup(ctx, cert, result); err != nil || replay {
		t.Fatal("complete checkpoint cleanup", err)
	}
	// The journal retains the entire cleanup, including its delete receipt.
	return checkpointDeletedDigest(result)
}
