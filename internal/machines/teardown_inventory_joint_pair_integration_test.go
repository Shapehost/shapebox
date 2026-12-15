//go:build integration

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/teardownproof"
	"github.com/shapehost/shapebox/internal/teardownproof/jointtest"
)

// Expected evidence comes from delivered commands and the Linux responses,
// independently of the SQL review's reconstruction of those same records.
type jointPairEvidence struct {
	sourceDelete hostruntime.DeleteReceipt
	fork         teardownproof.Terminal
	capture      teardownproof.Snapshot
	restore      hostruntime.RecoveryRestoreBinding
}

func jointSnapshotFork(t *testing.T, ctx context.Context, s *Store, cert *x509.Certificate, source Command, send, receive func(any), runToStop func(Command) hostruntime.PersistentStatus, remove func(Command) hostruntime.DeleteReceipt) jointPairEvidence {
	t.Helper()
	snapshot := func(c hostruntime.SnapshotCommand) hostruntime.SnapshotResult {
		t.Helper()
		if _, err := s.AuthorizeSnapshot(ctx, cert, c.OperationID, c.SHA256()); err != nil {
			t.Fatal("authorize snapshot", c.Action, err)
		}
		send(c)
		var r hostruntime.SnapshotResult
		receive(&r)
		if err := r.ValidateFor(c); err != nil {
			t.Fatal("snapshot response", c.Action, err)
		}
		waitForLinuxTime(t, ctx, "snapshot", r.Manifest.CreatedAt)
		if _, replay, err := s.CompleteSnapshot(ctx, cert, r); err != nil || replay {
			t.Fatal("complete snapshot", c.Action, err)
		}
		return r
	}
	snap, replay, err := s.CreateSnapshot(ctx, "operator", execProject, source.MachineID, "capture")
	if err != nil || replay {
		t.Fatal("capture", err)
	}
	ready := snapshot(snap.Command)
	m, replay, err := s.RestoreSnapshot(ctx, "operator", execProject, snap.ID, "restore")
	if err != nil || replay {
		t.Fatal("restore", err)
	}
	fork, err := s.NextCommand(ctx, cert)
	if err != nil || fork == nil || fork.MachineID != m.ID || fork.OperationID != m.CurrentOperationID || fork.SnapshotID != snap.ID || fork.SnapshotManifestSHA256 != ready.ManifestSHA256 || fork.NodeGeneration != source.NodeGeneration {
		t.Fatal("fork delivery", err)
	}
	spec, err := fork.SnapshotRestoreSpec()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.AckCommand(ctx, cert, fork.OperationID, fork.SHA256()); err != nil {
		t.Fatal("acknowledge fork", err)
	}
	if _, err = s.AuthorizeStart(ctx, cert, fork.OperationID, fork.SHA256()); err != nil {
		t.Fatal("authorize fork", err)
	}
	send(spec)
	stopped := runToStop(*fork)
	deleted := remove(*fork)
	sourceDelete := remove(source)
	pair, replay, err := s.DeleteSnapshot(ctx, "operator", execProject, snap.ID, "delete-pair")
	if err != nil || replay {
		t.Fatal("delete pair", err)
	}
	gone := snapshot(pair.Command)
	if gone.ManifestSHA256 != ready.ManifestSHA256 {
		t.Fatal("snapshot changed during restore")
	}
	return jointPairEvidence{
		sourceDelete: sourceDelete,
		fork: teardownproof.Terminal{
			Owner:           hostruntime.RecoveryOwnerClaim{OwnerOperationID: fork.OperationID, MachineID: fork.MachineID, ProjectID: execProject},
			HeadOperationID: fork.OperationID, GenerationSHA256: fork.NodeGeneration,
			StopSHA256: checkpointDeletedDigest(stopped), DeleteSHA256: checkpointDeletedDigest(deleted),
		},
		capture: teardownproof.Snapshot{
			Binding: hostruntime.RecoverySnapshotBinding{SnapshotID: snap.ID, ProjectID: execProject, SourceMachineID: source.MachineID,
				ManifestSHA256: ready.ManifestSHA256, State: hostruntime.RecoverySnapshotDeleted, DiskMiB: (ready.Manifest.Root.Bytes + ready.Manifest.Data.Bytes + (1 << 20) - 1) >> 20},
			CaptureSHA256: snap.Command.SHA256(), DeleteSHA256: pair.Command.SHA256(),
		},
		restore: hostruntime.RecoveryRestoreBinding{OperationID: fork.OperationID, CommandSHA256: fork.SHA256(), SnapshotID: snap.ID, ManifestSHA256: ready.ManifestSHA256, SpecSHA256: spec.SHA256()},
	}
}

// Both owners have paired evidence. There is no unpaired assignment for
// the independent audit witness to attest to in this history.
func (pair jointPairEvidence) sign(t *testing.T, ctx context.Context, s *Store, scope teardownReviewScope, key ed25519.PrivateKey, source teardownproof.Terminal) jointtest.Review {
	t.Helper()
	var body []byte
	signed, err := s.reviewTeardownJournal(ctx, func(context.Context) (teardownReviewScope, error) { return scope, nil }, func(_ context.Context, b []byte) ([]byte, error) {
		if body != nil {
			t.Fatal("duplicate signature request")
		}
		body = bytes.Clone(b)
		return ed25519.Sign(key, b), nil
	}, time.Now)
	if err != nil || signed == nil || !bytes.Equal(body, signed.Body) || !ed25519.Verify(scope.Key[:], body, signed.Signature) {
		t.Fatal("paired SQL review", err)
	}
	var claims teardownproof.Claims
	if err = json.Unmarshal(body, &claims); err != nil || claims.Paired == nil || len(claims.Machines) != 2 || len(claims.Paired.Snapshots) != 1 || len(claims.Paired.Restores) != 1 {
		t.Fatal("incomplete signed pair", err)
	}
	first, last := source, pair.fork
	if first.Owner.OwnerOperationID > last.Owner.OwnerOperationID {
		first, last = last, first
	}
	if claims.Machines[0].Evidence != first || claims.Machines[1].Evidence != last || claims.Paired.Snapshots[0] != pair.capture || claims.Paired.Restores[0] != pair.restore {
		t.Fatal("signed pair differs from delivered commands or Linux receipts")
	}
	return jointtest.Review{Signed: *signed, Actor: scope.Actor, Challenge: scope.Challenge, ExportSHA256: fmt.Sprintf("%x", sha256.Sum256(body)), Snapshot: scope.Snapshot, Key: scope.Key}
}
