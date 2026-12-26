//go:build integration

package machines

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/qualificationtest"
)

func TestTeardownMixedSnapshotOwners(t *testing.T) {
	for _, history := range []string{"authorized", "ordinary assignment", "spontaneous head", "missing original shutdown", "missing head shutdown", "changed runtime UID", "overlapping restart", "start before capture",
		"original running UID", "restart running UID", "intermediate running UID", "late running status"} {
		t.Run(history, func(t *testing.T) { checkMixedSnapshotOwners(t, history, nil) })
	}
}

type mixedReview func(*Store, context.Context, teardownReviewScope, ed25519.PrivateKey, Command)

func teardownSnapshotNode(t *testing.T) (*Store, context.Context, Template, hostruntime.Receipt) {
	t.Helper()
	s, db, ctx, policy := admissionFixture(t)
	auditSigner(t, s)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO projects(id,name) VALUES($1,'Teardown')`, execProject)
	exec(`INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'operator','operator')`, execProject)
	if err := s.ConfigureQuota(ctx, "admin", execProject, Quota{Pool: "lab", Machines: 4, VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096}); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096}); err != nil {
		t.Fatal(err)
	}
	// An actual fork requires the initrd pin in the accepted host generation.
	var manifest []byte
	if err := db.QueryRowContext(ctx, `UPDATE node_artifact_policies SET manifest=manifest||jsonb_build_object('initrd',repeat('9',64)) WHERE id=$1 RETURNING manifest`, policy).Scan(&manifest); err != nil {
		t.Fatal(err)
	}
	r := restartReceiptFixture(t)
	r.OperationID = strings.Repeat("c", 32)
	if err := json.Unmarshal(manifest, r.HostGeneration.Artifacts); err != nil {
		t.Fatal(err)
	}
	r.HostGeneration.HelperSHA256 = r.HostGeneration.Artifacts.Helper
	body, digest := sealRestartReceipt(t, &r)
	requalify(t, ctx, db, "node-a", qualificationtest.Requalification{ID: r.OperationID, Generation: "$2", Receipt: "$3::jsonb", ReceiptSHA256: "$4", Args: []any{r.GenerationSHA256, string(body), digest}})
	exec(`UPDATE nodes SET reported_generation=$1 WHERE id='node-a'`, r.GenerationSHA256)
	template := admissionTemplate(t, s, ctx, policy)
	return s, ctx, template, r
}

func checkMixedSnapshotOwners(t *testing.T, history string, inspect mixedReview) {
	s, ctx, template, r := teardownSnapshotNode(t)
	cert := deliveryCert(t, s.db, ctx, "node-a")
	checkMixedSnapshotOwnersOnNode(t, history, inspect, s, ctx, template, r, cert)
}

func checkMixedSnapshotOwnersOnNode(t *testing.T, history string, inspect mixedReview, s *Store, ctx context.Context, template Template, r hostruntime.Receipt, cert *x509.Certificate) {
	t.Helper()
	db := s.db
	next := func() Command {
		t.Helper()
		c, err := s.NextCommand(ctx, cert)
		if err != nil || c == nil {
			t.Fatal("command", err)
		}
		if _, err = s.AckCommand(ctx, cert, c.OperationID, c.SHA256()); err != nil {
			t.Fatal(err)
		}
		return *c
	}
	remove := func(c Command) {
		t.Helper()
		var raw []byte
		if err := db.QueryRowContext(ctx, `SELECT report FROM machine_runtime_observations WHERE machine_id=$1 AND applied_revision=(SELECT observed_revision FROM machines WHERE id=$1)`, c.MachineID).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var prior RuntimeObservation
		if err := json.Unmarshal(raw, &prior); err != nil {
			t.Fatal(err)
		}
		d, _, err := s.Delete(ctx, "operator", execProject, c.MachineID, "delete-"+c.MachineID)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err = s.CompleteDelete(ctx, cert, deleteReceipt(c, d, prior)); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := s.Create(ctx, "operator", execProject, "source", template.ID); err != nil {
		t.Fatal(err)
	}
	source := next()
	snapshotStopFixture(t, s, ctx, cert, &source, "operator", execProject, true)
	snap, _, err := s.CreateSnapshot(ctx, "operator", execProject, source.MachineID, "capture")
	if err != nil {
		t.Fatal(err)
	}
	m := hostruntime.SnapshotManifest{Version: 1, Command: snap.Command, Consistency: "offline", Durability: "local_ready", Root: hostruntime.SnapshotDisk{Bytes: 128 << 20, SHA256: strings.Repeat("a", 64)}, Data: hostruntime.SnapshotDisk{Bytes: 128 << 20, SHA256: strings.Repeat("b", 64)}, CreatedAt: time.Now().UTC()}
	finish := func(c hostruntime.SnapshotCommand, state string) {
		t.Helper()
		if _, _, err := s.CompleteSnapshot(ctx, cert, hostruntime.SnapshotResult{Version: 1, OperationID: c.OperationID, CommandSHA256: c.SHA256(), SnapshotID: snap.ID, State: state, Manifest: &m, ManifestSHA256: m.SHA256()}); err != nil {
			t.Fatal(err)
		}
	}
	finish(snap.Command, "ready")
	remove(source)
	if _, _, err = s.RestoreSnapshot(ctx, "operator", execProject, snap.ID, "fork"); err != nil {
		t.Fatal(err)
	}
	stopFork := func(c Command) {
		t.Helper()
		running := runtimeReport(c, "running", true)
		running.Status.StartedAt = running.ObservedAt
		if c.Generation == 1 && history == "late running status" {
			running.Status.StartedAt = running.Status.StartedAt.Add(-time.Microsecond)
		}
		if c.Generation == 1 && history == "start before capture" {
			running.Status.StartedAt = m.CreatedAt.Add(-time.Minute)
		}
		if c.Generation > 1 {
			switch history {
			case "changed runtime UID":
				running.Status.Evidence.RuntimeUID++
			case "overlapping restart":
				running.Status.StartedAt = running.Status.StartedAt.Add(-time.Minute)
			}
		}
		changedUID := (c.Generation == 1 && history == "original running UID") || (c.Generation > 1 && history == "restart running UID")
		if changedUID {
			running.Status.Evidence.RuntimeUID++
		}
		if _, _, err := s.ObserveRuntime(ctx, cert, running); err != nil {
			t.Fatal(err)
		}
		if c.Generation == 1 && (history == "intermediate running UID" || history == "authorized") {
			again := running
			again.ReportKey = strings.Repeat("5", 32)
			again.ObservedAt = time.Now().UTC()
			if history == "intermediate running UID" {
				again.Status.Evidence.RuntimeUID++
			}
			if receipt, _, err := s.ObserveRuntime(ctx, cert, again); err != nil || !receipt.Applied {
				t.Fatal(receipt, err)
			}
		}
		spontaneous := c.Generation > 1 && history == "spontaneous head"
		stopped := running
		if changedUID {
			stopped.Status.Evidence.RuntimeUID--
		}
		stopped.ReportKey = strings.Repeat("4", 32)
		stopped.Status.State = "stopped"
		stopped.Status.Evidence.CleanupVerified = true
		var op string
		if !spontaneous {
			stop, _, err := s.Stop(ctx, "operator", execProject, c.MachineID, "stop-"+c.OperationID)
			if err != nil {
				t.Fatal(err)
			}
			op = stop.OperationID
			if !(c.Generation == 1 && history == "missing original shutdown" || c.Generation > 1 && history == "missing head shutdown") {
				stopped.Status.Shutdown = &hostruntime.ShutdownEvidence{Version: 1, StopOperationID: op, StartOperationID: c.OperationID, StartCommandSHA256: c.SHA256(), GuestBootID: running.Status.GuestBootID, ProcessExited: true, Outcome: "unconfirmed_exit"}
			}
		}
		stopped.ObservedAt = time.Now().UTC()
		at := stopped.ObservedAt
		if c.Generation == 1 && history == "late running status" {
			at = running.Status.StartedAt.Add(time.Nanosecond)
		}
		stopped.Status.StoppedAt = &at
		if _, _, err := s.ObserveRuntime(ctx, cert, stopped); err != nil {
			t.Fatal(err)
		}
		if history == "authorized" {
			// A late report recorded without an applied revision cannot
			// supersede the terminal observation or change its identity.
			late := running
			late.ReportKey = strings.Repeat("6", 32)
			late.ObservedAt = time.Now().UTC()
			if receipt, _, err := s.ObserveRuntime(ctx, cert, late); err != nil || receipt.Applied {
				t.Fatal(receipt, err)
			}
		}
		if !spontaneous {
			if _, _, err := s.CompleteStop(ctx, cert, StopResult{StopOperationID: op, CommandSHA256: c.SHA256(), Status: stopped.Status}); err != nil {
				t.Fatal(err)
			}
		}
	}
	fork := next()
	stopFork(fork)
	if _, _, err = s.Start(ctx, "operator", execProject, fork.MachineID, "restart"); err != nil {
		t.Fatal(err)
	}
	if history == "authorized" {
		// Exercise a stop between two restarts as well as both endpoints.
		stopFork(next())
		if _, _, err = s.Start(ctx, "operator", execProject, fork.MachineID, "restart-again"); err != nil {
			t.Fatal(err)
		}
	}
	head := next()
	stopFork(head)
	remove(head)
	var ordinary Command
	if history == "ordinary assignment" {
		if _, _, err = s.Create(ctx, "operator", execProject, "ordinary", template.ID); err != nil {
			t.Fatal(err)
		}
		ordinary = next()
		snapshotStopFixture(t, s, ctx, cert, &ordinary, "operator", execProject, true)
		remove(ordinary)
	}
	if _, err := db.ExecContext(ctx, `UPDATE node_capacities SET maintenance=true WHERE node_id=$1`, source.NodeID); err != nil {
		t.Fatal(err)
	}
	check := func(conflict bool) {
		t.Helper()
		got, err := s.teardownCandidatesAt(ctx, "admin", source.NodeID, source.NodeGeneration, r.OperationID)
		if conflict {
			if !errors.Is(err, ErrConflict) || got != nil {
				t.Fatalf("expected refusal, got %v, %v", got, err)
			}
			return
		}
		want := []hostruntime.RecoveryOwnerClaim{{OwnerOperationID: source.OperationID, ProjectID: execProject, MachineID: source.MachineID}, {OwnerOperationID: fork.OperationID, ProjectID: execProject, MachineID: fork.MachineID}}
		slices.SortFunc(want, func(a, b hostruntime.RecoveryOwnerClaim) int {
			return strings.Compare(a.OwnerOperationID, b.OwnerOperationID)
		})
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("owners %v, want %v, error %v", got, want, err)
		}
	}
	check(true)
	d, _, err := s.DeleteSnapshot(ctx, "operator", execProject, snap.ID, "delete-pair")
	if err != nil {
		t.Fatal(err)
	}
	check(true)
	finish(d.Command, "deleted")
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	scope := teardownReviewScope{Installation: fixtureInstallationPins(), Schema: teardownFixtureSchema(ctx, s), QualificationChallengeID: r.OperationID, Actor: "admin", NodeID: source.NodeID, GenerationSHA256: source.NodeGeneration, InstallPlanSHA256: strings.Repeat("a", 64), Challenge: strings.Repeat("b", 64), Snapshot: 42, Key: [32]byte(pub)}
	if history == "ordinary assignment" {
		if inspect != nil {
			inspect(s, ctx, scope, key, ordinary)
		} else {
			checkMixedAssignmentExport(t, s, ctx, scope, key, ordinary)
		}
		return
	}
	if history != "authorized" {
		check(true)
		review, err := s.reviewTeardownJournal(ctx, func(context.Context) (teardownReviewScope, error) {
			return scope, nil
		}, func(context.Context, []byte) ([]byte, error) { t.Fatal("invalid fork reached signer"); return nil, nil }, time.Now)
		if review != nil || !errors.Is(err, ErrConflict) {
			t.Fatalf("invalid review %v, error %v", review, err)
		}
		return
	}
	check(false)
	proof, err := s.teardownEvidence(ctx, teardownFixtureSchema(ctx, s), "admin", source.NodeID, source.NodeGeneration, r.OperationID)
	if err != nil || len(proof.Owners) != 2 || proof.Paired == nil || proof.Paired.Version != 1 || len(proof.Paired.Restores) != 1 || len(proof.Paired.Snapshots) != 1 {
		t.Fatal("missing paired history", err)
	}
	if inspect != nil {
		inspect(s, ctx, scope, key, source)
		return
	}
	checkSignedPairedReview(t, s, ctx, source.NodeID, r.OperationID, proof)
	capture := proof.Paired.Snapshots[0]
	if capture.Binding.SnapshotID != snap.ID || capture.Binding.SourceMachineID != source.MachineID || capture.Binding.ManifestSHA256 != m.SHA256() || capture.CaptureSHA256 != snap.Command.SHA256() || capture.DeleteSHA256 != d.Command.SHA256() {
		t.Fatal("wrong capture/deletion proof")
	}
	restore, err := teardownRestoreBinding(fork)
	if err != nil || proof.Paired.Restores[0] != restore {
		t.Fatal("restart replaced the fork's original restore", err)
	}
	for _, terminal := range proof.Owners {
		if terminal.Owner.MachineID == fork.MachineID && (terminal.HeadOperationID != head.OperationID || terminal.Owner.OwnerOperationID != fork.OperationID) {
			t.Fatal("fork head and owner conflated")
		}
	}

	sourceOwner := hostruntime.RecoveryOwnerClaim{OwnerOperationID: source.OperationID, MachineID: source.MachineID, ProjectID: execProject}
	forkOwner := hostruntime.RecoveryOwnerClaim{OwnerOperationID: fork.OperationID, MachineID: fork.MachineID, ProjectID: execProject}
	refuseMutation := func(name, query string, args ...any) {
		t.Run(name, func(t *testing.T) {
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			result, err := tx.ExecContext(ctx, query, args...)
			if err != nil {
				t.Fatal(err)
			}
			if n, err := result.RowsAffected(); err != nil || n != 1 {
				t.Fatalf("mutated %d rows, error %v", n, err)
			}
			if err := teardownDeletedOwners(ctx, tx, source.NodeID, *r.HostGeneration, []hostruntime.RecoveryOwnerClaim{sourceOwner, forkOwner}); !errors.Is(err, ErrConflict) {
				t.Fatalf("damaged fork accepted, error %v", err)
			}
		})
	}
	// Keep the completion JSON and database column consistent while
	// moving each stop just past the next acknowledgment or final deletion.
	const lateStop = `UPDATE machine_stops s SET completed_at=b.late,
	  completion=jsonb_set(s.completion,'{completed_at}',to_jsonb(b.late))
	FROM (
	  SELECT i.operation_id,COALESCE(a.received_at,d.completed_at)+interval '1 microsecond' AS late
	  FROM machine_incarnations i
	  JOIN machine_deletions d ON d.machine_id=i.machine_id
	  LEFT JOIN machine_incarnations n ON n.previous_operation_id=i.operation_id
	  LEFT JOIN machine_command_receipts a ON a.operation_id=n.operation_id
	  WHERE i.machine_id=(SELECT machine_id FROM machine_incarnations WHERE operation_id=$1)
	  AND i.generation=$2
	) b WHERE s.create_operation_id=b.operation_id`
	refuseMutation("original stop after restart acknowledgment", lateStop, fork.OperationID, 1)
	refuseMutation("intermediate stop after restart acknowledgment", lateStop, fork.OperationID, 2)
	refuseMutation("final stop after deletion", lateStop, fork.OperationID, 3)
	refuseMutation("shutdown before stop request", `UPDATE machine_stops s SET requested_at=v.received_at+interval '1 microsecond'
 FROM machine_runtime_observations v WHERE s.create_operation_id=$1 AND v.operation_id=s.create_operation_id
 AND v.applied_revision=(SELECT max(applied_revision) FROM machine_runtime_observations WHERE operation_id=$1)
 AND v.received_at+interval '1 microsecond'<=s.completed_at`, head.OperationID)
	refuseMutation("fork head compute release", `UPDATE machine_reservations SET compute_released_at=compute_released_at-interval '1 microsecond'
 WHERE machine_id=$1`, fork.MachineID)
	refuseMutation("fork head stop revision", `UPDATE operations SET revision=revision+1
 WHERE id=(SELECT operation_id FROM machine_stops WHERE create_operation_id=$1)`, head.OperationID)
	refuseMutation("fork head stop request digest", `UPDATE operations SET request_sha256=decode(repeat('00',32),'hex')
 WHERE id=(SELECT operation_id FROM machine_stops WHERE create_operation_id=$1)`, head.OperationID)
	refuseMutation("fork head stop extra field", `UPDATE operations SET desired_state=desired_state || '{"extra":true}'::jsonb
 WHERE id=(SELECT operation_id FROM machine_stops WHERE create_operation_id=$1)`, head.OperationID)
	for name, query := range map[string]string{
		"stop completion owner":     `UPDATE machine_stops SET completion=jsonb_set(completion,'{machine_id}',to_jsonb(operation_id)) WHERE create_operation_id=$1`,
		"stop completion time":      `UPDATE machine_stops SET completed_at=completed_at+interval '1 second' WHERE create_operation_id=$1`,
		"missing restart start":     `DELETE FROM machine_runtime_observations WHERE operation_id=(SELECT operation_id FROM machine_incarnations WHERE previous_operation_id=$1) AND applied_revision IS NOT NULL AND report->'status'->>'state'='running'`,
		"unreleased restore":        `UPDATE snapshot_restore_references SET released_at=NULL WHERE operation_id=$1`,
		"fork deletion target":      `UPDATE operations SET desired_state='{}' WHERE id=(SELECT operation_id FROM machine_deletions WHERE machine_id=(SELECT machine_id FROM machine_incarnations WHERE operation_id=$1))`,
		"missing restore reference": `DELETE FROM snapshot_restore_references WHERE operation_id=$1`,
		"foreign restart origin":    `UPDATE outbox_events SET payload=payload-'restore_identity' WHERE operation_id=(SELECT operation_id FROM machine_incarnations WHERE previous_operation_id=$1) AND event_type='operation.requested'`,
	} {
		refuseMutation(name, query, fork.OperationID)
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for _, owners := range [][]hostruntime.RecoveryOwnerClaim{{sourceOwner}, {forkOwner}, {sourceOwner, forkOwner, forkOwner}} {
		if err := teardownDeletedOwners(ctx, tx, source.NodeID, *r.HostGeneration, owners); !errors.Is(err, ErrConflict) {
			t.Fatalf("unmatched or repeated origin accepted %v", err)
		}
	}
	// The current transaction keeps the original evidence while fresh reads refuse.
	signed, refreshed := false, false
	review, err := s.reviewTeardownJournal(ctx, func(context.Context) (teardownReviewScope, error) {
		if signed {
			if _, err := db.ExecContext(ctx, `UPDATE machine_stops SET receipt_sha256=decode(repeat('00',32),'hex') WHERE create_operation_id=$1`, fork.OperationID); err != nil {
				t.Fatal(err)
			}
			refreshed = true
		}
		return scope, nil
	}, func(_ context.Context, body []byte) ([]byte, error) {
		signed = true
		return ed25519.Sign(key, body), nil
	}, time.Now)
	if !refreshed || review != nil || !errors.Is(err, ErrConflict) {
		t.Fatalf("refreshed %v, review %v, error %v", refreshed, review, err)
	}
	check(true)
	if err := teardownDeletedOwners(ctx, tx, source.NodeID, *r.HostGeneration, []hostruntime.RecoveryOwnerClaim{sourceOwner, forkOwner}); err != nil {
		t.Fatal(err)
	}
}
