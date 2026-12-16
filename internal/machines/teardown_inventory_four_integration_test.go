//go:build integration

package machines

import (
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// The installed drill ran two source/fork pairs sequentially on one node
// with room for two machines. Both sources and both forks must survive
// in the signed history after their reservations have all been released.
// Only the helper receipts are synthetic. No guest or memory image is used.
func TestTeardownFourOwnerSnapshotReview(t *testing.T) {
	s, ctx, template, q := teardownSnapshotNode(t)
	const node = "node-a"
	cert := deliveryCert(t, s.db, ctx, node)
	if err := s.ConfigureQuota(ctx, "admin", execProject, Quota{Pool: "lab", Machines: 2, VCPUs: 2, MemoryMiB: 2048, DiskMiB: 4096}); err != nil {
		t.Fatal(err)
	}
	terminals := map[string]teardownTerminalProof{}
	record := func(initial, head Command, stopped hostruntime.PersistentStatus, deleted any) {
		owner := hostruntime.RecoveryOwnerClaim{OwnerOperationID: initial.OperationID, MachineID: initial.MachineID, ProjectID: execProject}
		terminals[initial.OperationID] = teardownTerminalProof{Owner: owner, HeadOperationID: head.OperationID, GenerationSHA256: q.GenerationSHA256, StopSHA256: checkpointDeletedDigest(stopped), DeleteSHA256: checkpointDeletedDigest(deleted)}
	}
	start := func(machine Machine) Command {
		t.Helper()
		c, err := s.NextCommand(ctx, cert)
		if err != nil || c == nil || c.MachineID != machine.ID || c.OperationID != machine.CurrentOperationID {
			t.Fatal("delivery", err)
		}
		if _, err = s.AckCommand(ctx, cert, c.OperationID, c.SHA256()); err != nil {
			t.Fatal(err)
		}
		if _, err = s.AuthorizeStart(ctx, cert, c.OperationID, c.SHA256()); err != nil {
			t.Fatal(err)
		}
		return *c
	}
	remove := func(c Command, stop StopResult) {
		t.Helper()
		d, _, err := s.Delete(ctx, "operator", execProject, c.MachineID, "delete-"+c.MachineID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.AuthorizeDelete(ctx, cert, c.OperationID, c.SHA256()); err != nil {
			t.Fatal(err)
		}
		deleted := deleteReceipt(c, d, RuntimeObservation{Status: stop.Status})
		if _, _, err = s.CompleteDelete(ctx, cert, deleted); err != nil {
			t.Fatal(err)
		}
		record(c, c, stop.Status, deleted)
	}
	stop := func(c Command) StopResult {
		t.Helper()
		running := runtimeReport(c, "running", true)
		running.Status.StartedAt = running.ObservedAt
		if c.Action == "machine.restore" {
			boot := "abcdef01-2345-6789-0123-456789abcdef"
			running.Status.GuestBootID, running.Status.Evidence.GuestBootID = boot, boot
			running.Status.Evidence.RuntimeUID++
		}
		if _, _, err := s.ObserveRuntime(ctx, cert, running); err != nil {
			t.Fatal(err)
		}
		op, _, err := s.Stop(ctx, "operator", execProject, c.MachineID, "stop-"+c.MachineID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.AuthorizeStop(ctx, cert, c.OperationID, c.SHA256()); err != nil {
			t.Fatal(err)
		}
		return completeSnapshotStop(t, s, ctx, cert, &c, running, op, true)
	}
	fork := func(m hostruntime.SnapshotManifest) Command {
		t.Helper()
		machine, _, err := s.RestoreSnapshot(ctx, "operator", execProject, m.Command.SnapshotID, "fork-"+m.Command.SnapshotID)
		if err != nil {
			t.Fatal("restore", err)
		}
		c := start(machine)
		if c.Action != "machine.restore" || c.SnapshotID != m.Command.SnapshotID || c.SnapshotManifestSHA256 != m.SHA256() {
			t.Fatal("wrong fork source")
		}
		remove(c, stop(c))
		return c
	}
	source, _, err := s.Create(ctx, "operator", execProject, "ordinary", template.ID)
	if err != nil {
		t.Fatal(err)
	}
	initial := start(source)
	stopped := stop(initial)
	snap, _, err := s.CreateSnapshot(ctx, "operator", execProject, source.ID, "capture-ordinary")
	if err != nil {
		t.Fatal(err)
	}
	manifest := hostruntime.SnapshotManifest{Version: 1, Command: snap.Command, Consistency: "offline", Durability: "local_ready", CreatedAt: snap.Command.IssuedAt,
		Root: hostruntime.SnapshotDisk{Bytes: 128 << 20, SHA256: strings.Repeat("a", 64)}, Data: hostruntime.SnapshotDisk{Bytes: 128 << 20, SHA256: strings.Repeat("b", 64)}}
	finish := func(c hostruntime.SnapshotCommand, state string) {
		t.Helper()
		if _, err := s.AuthorizeSnapshot(ctx, cert, c.OperationID, c.SHA256()); err != nil {
			t.Fatal(err)
		}
		receipt := hostruntime.SnapshotResult{Version: 1, OperationID: c.OperationID, CommandSHA256: c.SHA256(), SnapshotID: snap.ID, State: state, Manifest: &manifest, ManifestSHA256: manifest.SHA256()}
		if _, _, err := s.CompleteSnapshot(ctx, cert, receipt); err != nil {
			t.Fatal(err)
		}
	}
	finish(snap.Command, "ready")
	ordinaryFork := fork(manifest)
	remove(initial, stopped)
	pair, _, err := s.DeleteSnapshot(ctx, "operator", execProject, snap.ID, "delete-ordinary")
	if err != nil {
		t.Fatal(err)
	}
	finish(pair.Command, "deleted")

	var warmFork Command
	warm := makeWarmSnapshotHistory(t, s, ctx, cert, template, true, func(m hostruntime.SnapshotManifest) { warmFork = fork(m) })
	record(warm.initial, warm.head, warm.stopped.Status, warm.result)
	if _, err = s.SetNodeMaintenanceMode(ctx, "admin", node, NodeMaintenanceTransition{From: NodeModeActive, To: NodeModeCordoned}); err != nil {
		t.Fatal(err)
	}
	schema := teardownFixtureSchema(ctx, s)
	proof, err := s.teardownEvidence(ctx, schema, "admin", node, q.GenerationSHA256, q.OperationID)
	if err != nil || proof == nil || len(proof.Owners) != 4 || len(terminals) != 4 || proof.Paired == nil || len(proof.ordinary) != 0 {
		t.Fatal("four-owner evidence", err)
	}
	var owners []hostruntime.RecoveryOwnerClaim
	for _, terminal := range proof.Owners {
		id := terminal.Owner.OwnerOperationID
		if terminals[id] != terminal {
			t.Fatal("wrong terminal evidence", id)
		}
		delete(terminals, id)
		owners = append(owners, terminal.Owner)
	}
	snapshots, restores, ok := proof.Paired.Index(owners)
	if !ok || len(snapshots) != 2 || len(restores) != 2 {
		t.Fatal("expected both pairs and both forks")
	}
	checkPair := func(m hostruntime.SnapshotManifest, deleted SnapshotOperation, child Command) {
		t.Helper()
		capture := snapshots[m.Command.SnapshotID]
		restored, err := teardownRestoreBinding(child)
		if err != nil || restores[child.OperationID] != restored || capture.Binding.SourceMachineID != m.Command.SourceMachineID ||
			capture.Binding.ManifestSHA256 != m.SHA256() || capture.CaptureSHA256 != m.Command.SHA256() || capture.DeleteSHA256 != deleted.Command.SHA256() {
			t.Fatal("wrong pair binding", err)
		}
	}
	checkPair(manifest, pair, ordinaryFork)
	checkPair(warm.manifest, warm.pair, warmFork)
	checkSignedPairedReview(t, s, ctx, node, q.OperationID, proof)

	// Redirect just the warm fork to the other, equally real, deleted pair.
	// A stale export must be withheld even if the substitution occurs during signing.
	redirect := func(t *testing.T, from, to string) {
		t.Helper()
		res, err := s.db.ExecContext(ctx, "UPDATE snapshot_restore_references SET snapshot_id=$1 WHERE snapshot_id=$2 AND operation_id=$3", to, from, warmFork.OperationID)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			t.Fatal("restore reference", n, err)
		}
	}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	scope := teardownReviewScope{Schema: schema, Actor: "admin", NodeID: node, GenerationSHA256: q.GenerationSHA256, QualificationChallengeID: q.OperationID, InstallPlanSHA256: strings.Repeat("a", 64), Challenge: strings.Repeat("b", 64), Snapshot: 1, Key: [32]byte(pub)}
	// Each change is visible to the second transaction. Repeat the review
	// with that same change in place so the first read must also refuse it.
	refuse := func(t *testing.T, change func()) {
		t.Helper()
		for _, during := range []bool{true, false} {
			signed := false
			got, err := s.reviewTeardownJournal(ctx, func(context.Context) (teardownReviewScope, error) { return scope, nil }, func(_ context.Context, b []byte) ([]byte, error) {
				if !during || signed {
					t.Fatal("invalid history reached signer")
				}
				signed = true
				change()
				return ed25519.Sign(key, b), nil
			}, time.Now)
			if got != nil || !errors.Is(err, ErrConflict) || signed != during {
				t.Fatal("changed history", during, signed, err)
			}
		}
	}
	t.Run("crossed restore references", func(t *testing.T) {
		refuse(t, func() { redirect(t, warmFork.SnapshotID, ordinaryFork.SnapshotID) })
		redirect(t, ordinaryFork.SnapshotID, warmFork.SnapshotID)
	})
	for name, fork := range map[string]Command{"ordinary": ordinaryFork, "warm": warmFork} {
		t.Run(name+" live reference", func(t *testing.T) {
			var released time.Time
			const reference = " WHERE operation_id=$1 AND snapshot_id=$2"
			if err := s.db.QueryRowContext(ctx, "SELECT released_at FROM snapshot_restore_references"+reference, fork.OperationID, fork.SnapshotID).Scan(&released); err != nil {
				t.Fatal(err)
			}
			setRelease := func(at any) {
				t.Helper()
				res, err := s.db.ExecContext(ctx, "UPDATE snapshot_restore_references SET released_at=$3"+reference, fork.OperationID, fork.SnapshotID, at)
				if err != nil {
					t.Fatal(err)
				}
				if n, err := res.RowsAffected(); err != nil || n != 1 {
					t.Fatal("expected one reference", n, err)
				}
			}
			refuse(t, func() { setRelease(nil) })
			setRelease(released)
		})
	}
	checkSignedPairedReview(t, s, ctx, node, q.OperationID, proof)
}
