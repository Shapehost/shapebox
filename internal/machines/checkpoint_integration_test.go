//go:build integration

package machines

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"io"
	"strings"
	"testing"
	"time"
)

func TestManagedCheckpointSuspendResumeAuthorityAndHolds(t *testing.T) {
	testManagedCheckpointSuspend(t, false)
}

func TestManagedCheckpointSuspendCommitFailure(t *testing.T) {
	testManagedCheckpointSuspend(t, true)
}

func testManagedCheckpointSuspend(t *testing.T, inject bool) {
	s, db, ctx, cert, c, _ := execStoreFixture(t)
	r, replay, e := s.Suspend(ctx, "operator", execProject, c.MachineID, "checkpoint")
	if e != nil || replay {
		t.Fatal(r, e)
	}
	same, replay, e := s.Suspend(ctx, "operator", execProject, c.MachineID, "checkpoint")
	if e != nil || !replay || same.ID != r.ID {
		t.Fatal("admission replay", e)
	}
	if _, _, e = s.Suspend(ctx, "viewer", execProject, c.MachineID, "viewer"); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("viewer", e)
	}
	if _, _, e = s.AdmitExec(ctx, "operator", execProject, c.MachineID, "after-suspend", execInput()); !errors.Is(e, ErrConflict) {
		t.Fatal("fresh exec after suspend", e)
	}
	if _, e = s.AuthorizeCheckpointDiscovery(ctx, cert, r.ID, r.Discovery.SHA256()); e != nil {
		t.Fatal(e)
	}
	h := strings.Repeat("e", 64)
	compat := checkpoint.Compatibility{Architecture: "amd64", HostID: "lab", HostBootID: "01234567-89ab-cdef-0123-456789abcdee", HostKernel: "6.8", CPUFingerprintSHA256: h, MicrocodeFingerprintSHA256: h, FirecrackerVersion: "1.16.0", JailerVersion: "1.16.0", DeviceLayoutSHA256: h}
	observed := r.Discovery.IssuedAt
	d := hostruntime.CheckpointDiscoveryResult{Version: 1, Discovery: r.Discovery, RequestSHA256: r.Discovery.SHA256(), Compatibility: compat, ProfileSHA256: r.Discovery.Source.ProfileSHA256, GuestBootID: r.Discovery.Source.GuestBootID, ObservedAt: observed}
	r, _, e = s.CompleteCheckpointDiscovery(ctx, cert, d)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizeSuspend(ctx, cert, r.ID, r.SuspendCommand.SHA256()); e != nil {
		t.Fatal(e)
	}
	var freed bool
	if e = db.QueryRowContext(ctx, `SELECT compute_released_at IS NOT NULL FROM machine_reservations WHERE machine_id=$1`, c.MachineID).Scan(&freed); e != nil || freed {
		t.Fatal("intent freed compute", e)
	}
	sc := *r.SuspendCommand
	now := sc.IssuedAt.Add(time.Microsecond)
	manifest := checkpoint.Manifest{Version: 1, Kind: "execution", Durability: "local-only", SnapshotType: "full", CheckpointID: r.ID, Source: sc.ManifestSource(), Compatibility: compat, Resources: sc.Resources, CreatedAt: now, Artifacts: checkpoint.Artifacts{Root: checkpoint.Artifact{Bytes: 64 << 20, SHA256: h}, Data: checkpoint.Artifact{Bytes: 64 << 20, SHA256: h}, Memory: checkpoint.Artifact{Bytes: sc.Resources.MemoryMiB << 20, SHA256: h}, State: checkpoint.Artifact{Bytes: 4096, SHA256: h}}}
	result := hostruntime.SuspendResult{Version: 1, Command: sc, Manifest: manifest, SourceExit: checkpoint.ExitProof{Runtime: checkpoint.RuntimeIdentity{OperationID: c.OperationID, CommandSHA256: c.SHA256(), HostBootID: compat.HostBootID, PID: 100, StartTicks: 1, CgroupDevice: 1, CgroupInode: 1}, ReceiptSHA256: h, ExitedAt: now}, CompletedAt: now}
	if !result.ValidFor(sc) {
		t.Fatal("fixture")
	}
	r = checkpointReleaseCommit(t, ctx, s, inject, sc.Source.SuspendOperationID, func(store *Store) (CheckpointOperation, bool, error) {
		return store.CompleteSuspend(ctx, cert, result)
	})
	if !sameCheckpointJSON(r.SuspendReceipt, result) {
		t.Fatal("confirmed suspension receipt changed")
	}
	if e = db.QueryRowContext(ctx, `SELECT compute_released_at IS NOT NULL FROM machine_reservations WHERE machine_id=$1`, c.MachineID).Scan(&freed); e != nil || !freed {
		t.Fatal("source exit did not release compute", e)
	}
	var held bool
	if e = db.QueryRowContext(ctx, `SELECT released_at IS NULL FROM machine_checkpoint_reservations WHERE checkpoint_id=$1`, r.ID).Scan(&held); e != nil || !held {
		t.Fatal("checkpoint storage freed", e)
	}
	resumed, _, e := s.Resume(ctx, "operator", execProject, c.MachineID, "resume")
	if e != nil {
		t.Fatal(e)
	}
	if resumed.ResumeCommand == nil || resumed.ResumeCommand.Generation != 2 || resumed.ResumeCommand.AssignmentID == c.AssignmentID || !resumed.ResumeCommand.Valid() {
		t.Fatal("resume identity")
	}
	if _, e = s.AuthorizeResume(ctx, cert, r.ID, resumed.ResumeCommand.SHA256()); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE node_artifact_policies SET revoked_at=clock_timestamp()`); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizeResume(ctx, cert, r.ID, resumed.ResumeCommand.SHA256()); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("fresh authority survived drift", e)
	}
	if _, replay, e = s.CompleteSuspend(ctx, cert, result); e != nil || !replay {
		t.Fatal("historical source exit denied after drift", e)
	}
}

func TestManagedCheckpointConcurrentAdmissionAndRefresh(t *testing.T) {
	s, db, ctx, cert, c, _ := execStoreFixture(t)
	type outcome struct {
		r      CheckpointOperation
		replay bool
		e      error
	}
	results := make(chan outcome, 8)
	start := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func() {
			<-start
			r, replay, e := s.Suspend(ctx, "operator", execProject, c.MachineID, "same-suspend")
			results <- outcome{r, replay, e}
		}()
	}
	close(start)
	var r CheckpointOperation
	fresh := 0
	for i := 0; i < 8; i++ {
		got := <-results
		if got.e != nil {
			t.Fatal(got.e)
		}
		if r.ID != "" && r.ID != got.r.ID {
			t.Fatal("multiple checkpoint identities")
		}
		r = got.r
		if !got.replay {
			fresh++
		}
	}
	if fresh != 1 {
		t.Fatalf("fresh admissions %d", fresh)
	}
	var count int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM machine_checkpoint_reservations WHERE checkpoint_id=$1`, r.ID).Scan(&count); e != nil || count != 1 {
		t.Fatal("duplicate hold", count, e)
	}
	same, replay, e := s.RefreshCheckpointDiscovery(ctx, "operator", execProject, r.ID, r.Discovery.SHA256())
	if e != nil || !replay || same.Discovery.SHA256() != r.Discovery.SHA256() {
		t.Fatal("unexpired refresh", e)
	}
	// Move only the synthetic challenge window into the past, preserving its
	// valid duration. No production clock controls or expiry bypass exist.
	r.Discovery.IssuedAt = r.Discovery.IssuedAt.Add(-2 * time.Minute)
	r.Discovery.ExpiresAt = r.Discovery.ExpiresAt.Add(-2 * time.Minute)
	raw, _ := json.Marshal(r.Discovery)
	if _, e = db.ExecContext(ctx, `UPDATE machine_checkpoints SET discovery=$2,discovery_expires_at=$3 WHERE id=$1`, r.ID, string(raw), r.Discovery.ExpiresAt); e != nil {
		t.Fatal(e)
	}
	stale := r.Discovery
	start = make(chan struct{})
	for i := 0; i < 8; i++ {
		go func() {
			<-start
			v, replay, e := s.RefreshCheckpointDiscovery(ctx, "operator", execProject, r.ID, stale.SHA256())
			results <- outcome{v, replay, e}
		}()
	}
	close(start)
	fresh = 0
	var refreshed CheckpointOperation
	for i := 0; i < 8; i++ {
		got := <-results
		if got.e == nil {
			fresh++
			refreshed = got.r
			if got.replay {
				t.Fatal("expired replay")
			}
		} else if !errors.Is(got.e, ErrConflict) {
			t.Fatal(got.e)
		}
	}
	if fresh != 1 {
		t.Fatalf("refresh winners %d", fresh)
	}
	if refreshed.ID != r.ID || refreshed.Discovery.Source != stale.Source || refreshed.Discovery.ChallengeID == stale.ChallengeID {
		t.Fatal("refresh changed intent or reused challenge")
	}
	if _, e = s.AuthorizeCheckpointDiscovery(ctx, cert, r.ID, stale.SHA256()); !errors.Is(e, ErrConflict) {
		t.Fatal("stale grant", e)
	}
	h := strings.Repeat("e", 64)
	compat := checkpoint.Compatibility{Architecture: "amd64", HostID: "lab", HostBootID: "01234567-89ab-cdef-0123-456789abcdee", HostKernel: "6.8", CPUFingerprintSHA256: h, MicrocodeFingerprintSHA256: h, FirecrackerVersion: "1.16.0", JailerVersion: "1.16.0", DeviceLayoutSHA256: h}
	result := hostruntime.CheckpointDiscoveryResult{Version: 1, Discovery: stale, RequestSHA256: stale.SHA256(), Compatibility: compat, ProfileSHA256: stale.Source.ProfileSHA256, GuestBootID: stale.Source.GuestBootID, ObservedAt: stale.IssuedAt}
	if _, _, e = s.CompleteCheckpointDiscovery(ctx, cert, result); !errors.Is(e, ErrConflict) {
		t.Fatal("stale result", e)
	}
	result.Discovery = refreshed.Discovery
	result.RequestSHA256 = refreshed.Discovery.SHA256()
	result.ObservedAt = refreshed.Discovery.IssuedAt
	if _, _, e = s.CompleteCheckpointDiscovery(ctx, cert, result); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.RefreshCheckpointDiscovery(ctx, "operator", execProject, r.ID, refreshed.Discovery.SHA256()); !errors.Is(e, ErrConflict) {
		t.Fatal("refresh after commit", e)
	}
	if _, _, e = s.Delete(ctx, "operator", execProject, c.MachineID, "checkpoint-delete"); !errors.Is(e, ErrConflict) {
		t.Fatal("generic delete bypassed checkpoint hold", e)
	}
}

func TestManagedCheckpointRefreshRequiresCurrentAuthority(t *testing.T) {
	s, db, ctx, _, c, _ := execStoreFixture(t)
	r, _, e := s.Suspend(ctx, "operator", execProject, c.MachineID, "refresh-authority")
	if e != nil {
		t.Fatal(e)
	}
	for _, actor := range []string{"viewer", "foreign"} {
		if _, _, e = s.RefreshCheckpointDiscovery(ctx, actor, execProject, r.ID, r.Discovery.SHA256()); !errors.Is(e, ErrUnauthorized) {
			t.Fatal(actor, e)
		}
	}
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET reported_generation=$2 WHERE id=$1`, c.NodeID, strings.Repeat("f", 64)); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.RefreshCheckpointDiscovery(ctx, "operator", execProject, r.ID, r.Discovery.SHA256()); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("generation drift", e)
	}
	stored, e := s.GetCheckpoint(ctx, "operator", execProject, r.ID)
	if e != nil || stored.Discovery.SHA256() != r.Discovery.SHA256() {
		t.Fatal("rejected refresh changed challenge", e)
	}
	var held bool
	if e = db.QueryRowContext(ctx, `SELECT released_at IS NULL FROM machine_checkpoint_reservations WHERE checkpoint_id=$1`, r.ID).Scan(&held); e != nil || !held {
		t.Fatal("drift freed hold", e)
	}
}

func TestManagedCheckpointCleanupExactReceiptAndUnrelatedHold(t *testing.T) {
	testManagedCheckpointCleanupExactReceiptAndUnrelatedHold(t, false, "")
}

func TestManagedCheckpointCleanupExactReceiptAndUnrelatedHoldCommitFailure(t *testing.T) {
	testManagedCheckpointCleanupExactReceiptAndUnrelatedHold(t, true, "")
}

func TestManagedCheckpointCleanupInspection(t *testing.T) {
	for _, kind := range []string{"journal", "d1", "uncertain", "expired", "misbound", "mtls", "mtls_lost_grant", "d5", "d5_changed"} {
		t.Run(kind, func(t *testing.T) { testManagedCheckpointCleanupExactReceiptAndUnrelatedHold(t, false, kind) })
	}
}

func testManagedCheckpointCleanupExactReceiptAndUnrelatedHold(t *testing.T, injectCommitFailure bool, kind string) {
	useTLS := kind == "mtls" || kind == "mtls_lost_grant"
	var owner, other processIdentity
	enroll := deliveryCert
	if useTLS {
		enroll = owner.enroll
	}
	s, db, ctx, cert, c, template := execStoreFixtureWithCert(t, enroll)
	peer, _, e := s.Create(ctx, "operator", execProject, "unrelated", template.ID)
	if e != nil {
		t.Fatal(e)
	}
	r, _, e := s.Suspend(ctx, "operator", execProject, c.MachineID, "cleanup-source")
	if e != nil {
		t.Fatal(e)
	}
	h := strings.Repeat("e", 64)
	compat := checkpoint.Compatibility{Architecture: "amd64", HostID: "lab", HostBootID: "01234567-89ab-cdef-0123-456789abcdee", HostKernel: "6.8", CPUFingerprintSHA256: h, MicrocodeFingerprintSHA256: h, FirecrackerVersion: "1.16.0", JailerVersion: "1.16.0", DeviceLayoutSHA256: h}
	discovery := hostruntime.CheckpointDiscoveryResult{Version: 1, Discovery: r.Discovery, RequestSHA256: r.Discovery.SHA256(), Compatibility: compat, ProfileSHA256: r.Discovery.Source.ProfileSHA256, GuestBootID: r.Discovery.Source.GuestBootID, ObservedAt: r.Discovery.IssuedAt}
	r, _, e = s.CompleteCheckpointDiscovery(ctx, cert, discovery)
	if e != nil {
		t.Fatal(e)
	}
	sc := *r.SuspendCommand
	if kind == "d5" || kind == "d5_changed" {
		sc.IssuedAt = sc.IssuedAt.Add(-12 * time.Hour)
		raw, err := json.Marshal(sc)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = db.ExecContext(ctx, "UPDATE machine_checkpoints SET suspend_command=$1 WHERE id=$2", string(raw), r.ID); err != nil {
			t.Fatal(err)
		}
	}
	now := sc.IssuedAt
	manifest := checkpoint.Manifest{Version: 1, Kind: "execution", Durability: "local-only", SnapshotType: "full", CheckpointID: r.ID, Source: sc.ManifestSource(), Compatibility: compat, Resources: sc.Resources, CreatedAt: now, Artifacts: checkpoint.Artifacts{Root: checkpoint.Artifact{Bytes: 64 << 20, SHA256: h}, Data: checkpoint.Artifact{Bytes: 64 << 20, SHA256: h}, Memory: checkpoint.Artifact{Bytes: sc.Resources.MemoryMiB << 20, SHA256: h}, State: checkpoint.Artifact{Bytes: 4096, SHA256: h}}}
	suspended := hostruntime.SuspendResult{Version: 1, Command: sc, Manifest: manifest, SourceExit: checkpoint.ExitProof{Runtime: checkpoint.RuntimeIdentity{OperationID: c.OperationID, CommandSHA256: c.SHA256(), HostBootID: compat.HostBootID, PID: 100, StartTicks: 1, CgroupDevice: 1, CgroupInode: 1}, ReceiptSHA256: h, ExitedAt: now}, CompletedAt: now}
	if _, _, e = s.CompleteSuspend(ctx, cert, suspended); e != nil {
		t.Fatal(e)
	}
	r, _, e = s.DeleteCheckpointMachine(ctx, "operator", execProject, c.MachineID, "delete-checkpoint")
	if e != nil {
		t.Fatal(e)
	}
	same, replay, e := s.DeleteCheckpointMachine(ctx, "operator", execProject, c.MachineID, "delete-checkpoint")
	if e != nil || !replay || same.CleanupCommand.SHA256() != r.CleanupCommand.SHA256() {
		t.Fatal("delete admission replay", e)
	}
	if ev := wantAudit(t, ctx, db, "checkpoint.machine.delete", "operator", execProject, c.MachineID, r.CleanupCommand.OperationID); ev.Outcome != "accepted" || detail(ev, "checkpoint_id") != r.ID {
		t.Fatal("checkpoint delete event", ev)
	}
	// D8(a) can only diagnose this pending delete and cannot release a hold.
	hash := r.CleanupCommand.SHA256()
	before, err := usageFor(ctx, db, "project_id", execProject)
	if err != nil {
		t.Fatal(err)
	}
	if useTLS {
		enroll = other.enroll
	}
	foreign := damageOtherNodeWithCert(t, ctx, db, enroll)
	if target, err := s.cleanupDamageTarget(ctx, foreign, r.ID, hash); !errors.Is(err, ErrUnauthorized) || target.Cleanup.OperationID != "" {
		t.Fatal("foreign cleanup diagnosis", err)
	}
	if target, err := s.cleanupDamageTarget(ctx, cert, r.ID, c.SHA256()); !errors.Is(err, ErrConflict) || target.Cleanup.OperationID != "" {
		t.Fatal("wrong cleanup digest", err)
	}
	for _, commit := range []bool{false, true} {
		fault := unconfirmedRelease(t, ctx, s, commit)
		if target, err := fault.cleanupDamageTarget(ctx, cert, r.ID, hash); !errors.Is(err, errReleaseCommit) || target.Cleanup.OperationID != "" {
			t.Fatal("unconfirmed cleanup diagnosis", commit, err)
		}
	}
	target, err := s.cleanupDamageTarget(ctx, cert, r.ID, hash)
	if err != nil || !target.Valid() || target.Cleanup.SHA256() != hash || !sameCheckpointJSON(target.Suspended, suspended) {
		t.Fatal("pending cleanup diagnosis", err)
	}
	if after, err := usageFor(ctx, db, "project_id", execProject); err != nil || after != before {
		t.Fatal("cleanup diagnosis changed usage", err)
	}
	var retained bool
	if err := db.QueryRowContext(ctx, `SELECT c.state='cleaning' AND c.cleanup_receipt IS NULL
 AND m.desired_state='deleted' AND m.observed_state='suspended' AND o.status='pending'
 AND h.released_at IS NULL AND r.compute_released_at IS NOT NULL AND r.disk_released_at IS NULL AND r.released_at IS NULL
 FROM machine_checkpoints c JOIN machine_checkpoint_reservations h ON h.checkpoint_id=c.id
 JOIN machine_reservations r ON r.machine_id=c.machine_id JOIN machines m ON m.id=c.machine_id
 JOIN operations o ON o.id=c.cleanup_operation_id WHERE c.id=$1`, r.ID).Scan(&retained); err != nil || !retained {
		t.Fatal("cleanup diagnosis changed holds", err)
	}
	if _, e = db.ExecContext(ctx, `UPDATE node_artifact_policies SET revoked_at=clock_timestamp()`); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizeCheckpointCleanup(ctx, cert, r.ID, r.CleanupCommand.SHA256()); e != nil {
		t.Fatal("historical cleanup policy drift", e)
	}
	cc := *r.CleanupCommand
	receipt := hostruntime.CheckpointCleanupResult{Version: 1, Command: cc, Deleted: hostruntime.DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: cc.StartOperationID, CommandSHA256: cc.StartCommandSHA256, DeleteOperationID: cc.OperationID, ProfileSHA256: cc.ProfileSHA256, DeletedAt: now, RuntimeStopped: true, DisksRemoved: true}, CompletedAt: now, ArtifactsRemoved: true}
	if kind != "" {
		challenge := strings.Repeat("a", 32)
		checkReport := func(state, class string) {
			t.Helper()
			for _, actor := range []string{"operator", "viewer"} {
				report, err := s.CheckpointDamageDiagnoses(ctx, actor, c.MachineID)
				if !errors.Is(err, ErrUnauthorized) || report.CleanupHold != nil {
					t.Fatal("tenant saw cleanup inspection", actor, err)
				}
			}
			report, err := s.checkpointDamagePage(ctx, "admin", c.MachineID, 1)
			h := report.CleanupHold
			if err != nil || h == nil || h.CheckpointID != r.ID || h.OperationID != cc.OperationID ||
				h.State != state || h.Class != class || (h.RecordedAt != nil) != (class != "") ||
				len(report.Checkpoints)+len(report.Diagnoses)+len(report.Fences) != 0 {
				t.Fatal("cleanup hold report", state, h, err)
			}
			body, err := json.Marshal(report)
			if err != nil || strings.Contains(string(body), challenge) || strings.Contains(string(body), "source_root") {
				t.Fatal("unexpected inspection details", err)
			}
			report, err = unconfirmedRelease(t, ctx, s, true).CheckpointDamageDiagnoses(ctx, "admin", c.MachineID)
			if !errors.Is(err, errReleaseCommit) || report.CleanupHold != nil {
				t.Fatal("unconfirmed read exposed cleanup hold", err)
			}
		}
		checkHold := func() {
			t.Helper()
			if _, err := s.AuthorizeCheckpointCleanup(ctx, cert, r.ID, hash); !errors.Is(err, ErrConflict) {
				t.Fatal("cleanup grant", err)
			}
			if _, _, err := s.CompleteCheckpointCleanup(ctx, cert, receipt); !errors.Is(err, ErrConflict) {
				t.Fatal("cleanup completion", err)
			}
			if next, err := s.NextCheckpoint(ctx, cert); err != nil || next != nil {
				t.Fatal("held cleanup delivered", err)
			}
			if after, err := usageFor(ctx, db, "project_id", execProject); err != nil || after != before {
				t.Fatal("usage changed", err)
			}
		}
		if kind == "d5" || kind == "d5_changed" {
			testCleanupSamples(t, ctx, db, s, cert, target, kind == "d5_changed")
			checkHold()
			return
		}
		if useTLS {
			testCleanupInspectionTLS(t, ctx, db, s, owner, other, target, kind == "mtls_lost_grant", checkHold, checkReport)
			return
		}
		if kind == "expired" || kind == "misbound" {
			// A short, past window exercises expiry without sleeping.
			q := hostruntime.CleanupInspection{Target: target, Challenge: challenge, IssuedAt: suspended.CompletedAt, ExpiresAt: suspended.CompletedAt.Add(time.Microsecond)}
			machine := c.MachineID
			if kind == "misbound" {
				machine = peer.ID
			}
			if _, err := db.ExecContext(ctx, `INSERT INTO checkpoint_cleanup_inspections
 (checkpoint_id,machine_id,operation_id,challenge,inspection_sha256,issued_at,expires_at)
 VALUES ($1,$2,$3,$4,$5,$6,$7)`, r.ID, machine, cc.OperationID, challenge, q.SHA256(), q.IssuedAt, q.ExpiresAt); err != nil {
				t.Fatal(err)
			}
			checkHold()
			if kind == "expired" {
				checkReport("expired", "")
				lookup, err := json.Marshal(cleanupLookup{r.ID, hash, challenge})
				if err != nil {
					t.Fatal(err)
				}
				raw, err := s.cleanupProgressReply(ctx, cert, lookup)
				var progress cleanupProgress
				if err != nil || !canonicalCleanupMessage(raw, cleanupRequestLimit, &progress) || progress != (cleanupProgress{challenge, challenge, "expired", false}) {
					t.Fatal("expired lookup", progress, err)
				}
				if _, _, err = s.authorizeCleanupInspection(ctx, cert, r.ID, hash, r.ID, challenge, challenge); !errors.Is(err, ErrConflict) {
					t.Fatal("replaced expired grant", err)
				}
			} else {
				for _, id := range []string{c.MachineID, machine} {
					report, err := s.CheckpointDamageDiagnoses(ctx, "admin", id)
					if !errors.Is(err, ErrConflict) || report.CleanupHold != nil {
						t.Fatal("misbound inspection", err)
					}
				}
			}
			return
		}
		if kind == "uncertain" {
			q, g, err := unconfirmedRelease(t, ctx, s, true).authorizeCleanupInspection(ctx, cert, r.ID, hash, challenge, "", "")
			if !errors.Is(err, errReleaseCommit) || q.SHA256() != "" || g.Payload.Scope != "" {
				t.Fatal("unconfirmed inspection escaped", err)
			}
			checkHold()
			checkReport("pending", "")
			return
		}
		var issued hostruntime.CleanupInspection
		var g executiongrant.Grant
		q, err := hostruntime.ReceiveCleanupInspectionFixture(ctx, hostruntime.CleanupDamageTarget{Cleanup: cc, Suspended: suspended}, s.signer.PublicKey(), challenge, challenge, "", func(call context.Context, nonce string) (io.ReadCloser, error) {
			var issueErr error
			issued, g, issueErr = s.authorizeCleanupInspection(call, cert, r.ID, hash, nonce, "", "")
			if issueErr != nil {
				return nil, issueErr
			}
			raw, encodeErr := json.Marshal(g)
			if encodeErr != nil {
				return nil, encodeErr
			}
			return io.NopCloser(bytes.NewReader(raw)), nil
		})
		if err != nil || q.SHA256() == "" || q.SHA256() != issued.SHA256() {
			t.Fatal("inspection grant round trip", err)
		}
		if q.VerifyGrant(s.signer.PublicKey(), cc.NodeID, cc.NodeGenerationSHA256, challenge, challenge, g, q.ExpiresAt) == nil || q.VerifyGrant(s.signer.PublicKey(), cc.NodeID, cc.NodeGenerationSHA256, r.ID, challenge, g, q.IssuedAt) == nil {
			t.Fatal("expired or wrong challenge")
		}
		checkHold()
		checkReport("pending", "")
		d := damageDiagnosisKind(t, manifest, checkpoint.DamageTriggerCleanup, q.IssuedAt, kind)
		if kind == "d1" {
			if err := s.recordCleanupDiagnosis(ctx, cert, q, d); !errors.Is(err, ErrInvalid) {
				t.Fatal("wrong journal", err)
			}
			bindCandidateJournal(t, ctx, db, &d)
		}
		if err := s.recordCleanupDiagnosis(ctx, foreign, q, d); !errors.Is(err, ErrUnauthorized) {
			t.Fatal("foreign diagnosis", err)
		}
		wrong := q
		wrong.Challenge = strings.Repeat("b", 32)
		if err := s.recordCleanupDiagnosis(ctx, cert, wrong, d); !errors.Is(err, ErrConflict) {
			t.Fatal("unissued challenge", err)
		}
		if err := unconfirmedRelease(t, ctx, s, true).recordCleanupDiagnosis(ctx, cert, q, d); !errors.Is(err, errReleaseCommit) {
			t.Fatal("uncertain recording", err)
		}
		if err := s.recordCleanupDiagnosis(ctx, cert, q, d); err != nil {
			t.Fatal("exact replay", err)
		}
		changed := d
		changed.ObservedAt = changed.ObservedAt.Add(time.Microsecond)
		if err := s.recordCleanupDiagnosis(ctx, cert, q, changed); !errors.Is(err, ErrConflict) {
			t.Fatal("changed replay", err)
		}
		if _, _, err := s.authorizeCleanupInspection(ctx, cert, r.ID, hash, wrong.Challenge, "", ""); !errors.Is(err, ErrConflict) {
			t.Fatal("second inspection", err)
		}
		var raw []byte
		var stored checkpoint.DamageDiagnosis
		if err := db.QueryRowContext(ctx, `SELECT diagnosis FROM checkpoint_cleanup_inspections WHERE checkpoint_id=$1`, r.ID).Scan(&raw); err != nil || json.Unmarshal(raw, &stored) != nil || stored.SHA256() != d.SHA256() || checkpoint.DamageJournalHold(stored) != (kind == "journal") {
			t.Fatal("retained diagnosis", err)
		}
		if kind == "journal" {
			checkReport("journal_hold", d.Class)
		} else {
			checkReport("recorded", d.Class)
		}
		checkHold()
		// Keep the inspection digest intact but change an independent
		// suspension record. Reporting and exact replay must both refuse.
		drift := `UPDATE machine_checkpoints
 SET suspend_command=jsonb_set(suspend_command,'{checkpoint_id}',to_jsonb($2::text)) WHERE id=$1`
		otherID := peer.ID
		if kind == "journal" {
			drift = `UPDATE machine_checkpoints SET suspend_operation_id=$2 WHERE id=$1`
			otherID = cc.OperationID
		}
		if _, err := db.ExecContext(ctx, drift, r.ID, otherID); err != nil {
			t.Fatal(err)
		}
		if err := s.recordCleanupDiagnosis(ctx, cert, q, d); !errors.Is(err, ErrConflict) {
			t.Fatal("replayed with mismatched suspension", err)
		}
		if report, err := s.CheckpointDamageDiagnoses(ctx, "admin", c.MachineID); !errors.Is(err, ErrConflict) || report.CleanupHold != nil {
			t.Fatal("reported with mismatched suspension", err)
		}
		return
	}
	bad := receipt
	bad.Command.Checkpoints = append([]hostruntime.CheckpointPin{}, cc.Checkpoints...)
	bad.Command.Checkpoints[0].ManifestSHA256 = strings.Repeat("f", 64)
	if _, _, e = s.CompleteCheckpointCleanup(ctx, cert, bad); !errors.Is(e, ErrConflict) {
		t.Fatal("wrong pin cleanup", e)
	}
	var held bool
	if e = db.QueryRowContext(ctx, `SELECT released_at IS NULL FROM machine_checkpoint_reservations WHERE checkpoint_id=$1`, r.ID).Scan(&held); e != nil || !held {
		t.Fatal("bad receipt freed hold", e)
	}
	// Check the inventory consumed by the Android reviewer, not only the
	// reservation table. A rejected receipt must leave the hold visible.
	sourceInventory := func() Machine {
		t.Helper()
		rows, err := s.List(ctx, "operator", execProject)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range rows {
			if m.ID == c.MachineID {
				return m
			}
		}
		t.Fatal("checkpoint source missing from inventory")
		return Machine{}
	}
	if m := sourceInventory(); !m.CheckpointHeld || m.ObservedState == "deleted" {
		t.Fatal("inventory reported cleanup after rejected receipt")
	}
	confirmed := checkpointReleaseCommit(t, ctx, s, injectCommitFailure, cc.OperationID, func(store *Store) (CheckpointOperation, bool, error) {
		return store.CompleteCheckpointCleanup(ctx, cert, receipt)
	})
	if !sameCheckpointJSON(confirmed.CleanupReceipt, receipt) {
		t.Fatal("confirmed retry changed the receipt")
	}
	if target, err := s.cleanupDamageTarget(ctx, cert, r.ID, hash); !errors.Is(err, ErrConflict) || target.Cleanup.OperationID != "" {
		t.Fatal("completed cleanup accepted for diagnosis", err)
	}
	checkpointDeletedMachine(t, ctx, db, c.MachineID, c.OperationID, cc.OperationID)
	if m := sourceInventory(); m.CheckpointHeld || !m.RuntimeCurrent || m.DesiredState != "deleted" ||
		m.ObservedState != "deleted" || !confirmed.CleanupMatchesMachine(m) {
		t.Fatal("inventory does not confirm the committed checkpoint cleanup")
	}
	desired, e := s.Desired(ctx, cert, c.OperationID, c.SHA256())
	if e != nil || desired.DesiredState != "superseded" || desired.DeleteOperationID != "" {
		t.Fatal("completed checkpoint cleanup still requests ordinary delete", desired, e)
	}
	// A completed delete's receipt is immutable (migration 0098, CKP-102).
	if _, e = db.ExecContext(ctx, `UPDATE machine_checkpoints SET cleanup_receipt=jsonb_set(cleanup_receipt,'{artifacts_removed}','false'::jsonb) WHERE id=$1`, r.ID); e == nil || !strings.Contains(e.Error(), "completed checkpoint delete is immutable") {
		t.Fatal("completed cleanup receipt rewritten", e)
	}
	// An inconsistent retained typed result, written past the guard,
	// cannot supply terminal authority.
	replica := func(query string, args ...any) {
		t.Helper()
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err = tx.ExecContext(ctx, `SET LOCAL session_replication_role=replica`); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	replica(`UPDATE machine_checkpoints SET cleanup_receipt=jsonb_set(cleanup_receipt,'{artifacts_removed}','false'::jsonb) WHERE id=$1`, r.ID)
	if _, e = s.Desired(ctx, cert, c.OperationID, c.SHA256()); !errors.Is(e, ErrConflict) {
		t.Fatal("corrupt cleanup accepted", e)
	}
	rawReceipt, _ := json.Marshal(receipt)
	replica(`UPDATE machine_checkpoints SET cleanup_receipt=$2 WHERE id=$1`, r.ID, string(rawReceipt))
	if _, replay, e = s.CompleteCheckpointCleanup(ctx, cert, receipt); e != nil || !replay {
		t.Fatal("lost cleanup reply replay", e)
	}
	if e = db.QueryRowContext(ctx, `SELECT released_at IS NOT NULL FROM machine_checkpoint_reservations WHERE checkpoint_id=$1`, r.ID).Scan(&held); e != nil || !held {
		t.Fatal("checkpoint hold retained", e)
	}
	if e = db.QueryRowContext(ctx, `SELECT released_at IS NULL FROM machine_reservations WHERE machine_id=$1`, peer.ID).Scan(&held); e != nil || !held {
		t.Fatal("unrelated hold released", e)
	}
}

func TestManagedCheckpointTwoCyclesSeedObservationAndStop(t *testing.T) {
	s, db, ctx, cert, current, _ := execStoreFixture(t)
	original := current
	for cycle := 0; cycle < 2; cycle++ {
		key := fmt.Sprintf("cycle-%d", cycle)
		r, _, e := s.Suspend(ctx, "operator", execProject, current.MachineID, key)
		if e != nil {
			t.Fatal("suspend", cycle, e)
		}
		h := strings.Repeat("e", 64)
		compat := checkpoint.Compatibility{Architecture: "amd64", HostID: "lab", HostBootID: "01234567-89ab-cdef-0123-456789abcdee", HostKernel: "6.8", CPUFingerprintSHA256: h, MicrocodeFingerprintSHA256: h, FirecrackerVersion: "1.16.0", JailerVersion: "1.16.0", DeviceLayoutSHA256: h}
		d := hostruntime.CheckpointDiscoveryResult{Version: 1, Discovery: r.Discovery, RequestSHA256: r.Discovery.SHA256(), Compatibility: compat, ProfileSHA256: r.Discovery.Source.ProfileSHA256, GuestBootID: r.Discovery.Source.GuestBootID, ObservedAt: r.Discovery.IssuedAt}
		r, _, e = s.CompleteCheckpointDiscovery(ctx, cert, d)
		if e != nil {
			t.Fatal(e)
		}
		sc := *r.SuspendCommand
		manifest := checkpoint.Manifest{Version: 1, Kind: "execution", Durability: "local-only", SnapshotType: "full", CheckpointID: r.ID, Source: sc.ManifestSource(), Compatibility: compat, Resources: sc.Resources, CreatedAt: sc.IssuedAt, Artifacts: checkpoint.Artifacts{Root: checkpoint.Artifact{Bytes: 64 << 20, SHA256: h}, Data: checkpoint.Artifact{Bytes: 64 << 20, SHA256: h}, Memory: checkpoint.Artifact{Bytes: sc.Resources.MemoryMiB << 20, SHA256: h}, State: checkpoint.Artifact{Bytes: 4096, SHA256: h}}}
		suspended := hostruntime.SuspendResult{Version: 1, Command: sc, Manifest: manifest, SourceExit: checkpoint.ExitProof{Runtime: checkpoint.RuntimeIdentity{OperationID: current.OperationID, CommandSHA256: current.SHA256(), HostBootID: compat.HostBootID, PID: 100, StartTicks: 1, CgroupDevice: 1, CgroupInode: 1}, ReceiptSHA256: h, ExitedAt: sc.IssuedAt}, CompletedAt: sc.IssuedAt}
		if _, _, e = s.CompleteSuspend(ctx, cert, suspended); e != nil {
			t.Fatal(e)
		}
		r, _, e = s.Resume(ctx, "operator", execProject, current.MachineID, key)
		if e != nil {
			t.Fatal(e)
		}
		current = *r.ResumeCommand
		if _, e = s.AuthorizeResume(ctx, cert, r.ID, current.SHA256()); e != nil {
			t.Fatal(e)
		}
		rc := *current.CheckpointResume
		report := runtimeReport(current, "running", true)
		shape := rc.Manifest.Resources
		report.Status.StartedAt = rc.IssuedAt
		report.Status.ProfileSHA256 = rc.ProfileSHA256
		report.Status.RuntimeProfile = &shape
		report.Status.RuntimeProfileSHA256 = shape.SHA256()
		report.Status.GuestBootID = rc.Manifest.Source.GuestBootID
		report.Status.Evidence.GuestBootID = report.Status.GuestBootID
		resumed := hostruntime.ResumeResult{Version: 1, Command: rc, Status: report.Status, Runtime: checkpoint.RuntimeIdentity{OperationID: current.OperationID, CommandSHA256: current.SHA256(), HostBootID: compat.HostBootID, PID: 200, StartTicks: 2, CgroupDevice: 1, CgroupInode: 2}, CompletedAt: rc.IssuedAt}
		if !resumed.ValidFor(rc) {
			t.Fatal("resume fixture")
		}
		if _, _, e = s.CompleteResume(ctx, cert, resumed); e != nil {
			t.Fatal(e)
		}
		if _, replay, e := s.CompleteResume(ctx, cert, resumed); e != nil || !replay {
			t.Fatal("resume replay", e)
		}
		var count int
		if e = db.QueryRowContext(ctx, `SELECT count(*) FROM machine_runtime_observations WHERE operation_id=$1`, current.OperationID).Scan(&count); e != nil || count != 1 {
			t.Fatal("resume observation missing or duplicated", count, e)
		}
		if current.Generation != int64(cycle+2) || current.DiskOwnerOperationID != original.OperationID {
			t.Fatal("lineage changed")
		}
	}
	stop, _, e := s.Stop(ctx, "operator", execProject, current.MachineID, "resumed-stop")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizeStop(ctx, cert, current.OperationID, current.SHA256()); e != nil {
		t.Fatal("resume stop authority", e)
	}
	var raw []byte
	if e = db.QueryRowContext(ctx, `SELECT report FROM machine_runtime_observations WHERE operation_id=$1`, current.OperationID).Scan(&raw); e != nil {
		t.Fatal(e)
	}
	var observed RuntimeObservation
	if e = json.Unmarshal(raw, &observed); e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	observed.ReportKey = strings.Repeat("9", 32)
	observed.ObservedAt = now
	observed.Status.State = "stopped"
	observed.Status.StoppedAt = &now
	observed.Status.Evidence.CleanupVerified = true
	if _, _, e = s.ObserveRuntime(ctx, cert, observed); e != nil {
		t.Fatal("resumed liveness stop", e)
	}
	if _, _, e = s.CompleteStop(ctx, cert, StopResult{StopOperationID: stop.OperationID, CommandSHA256: current.SHA256(), Status: observed.Status}); e != nil {
		t.Fatal("resumed stop completion", e)
	}
}

func TestManagedCheckpointDeliverySkipsExpiredAndPrioritizesCleanup(t *testing.T) {
	s, db, ctx, cert, c, template := execStoreFixture(t)
	old, _, e := s.Suspend(ctx, "operator", execProject, c.MachineID, "old-discovery")
	if e != nil {
		t.Fatal(e)
	}
	peer := execStoreMachine(t, s, ctx, cert, template, "peer")
	newer, _, e := s.Suspend(ctx, "operator", execProject, peer.MachineID, "new-discovery")
	if e != nil {
		t.Fatal(e)
	}
	old.Discovery.IssuedAt = old.Discovery.IssuedAt.Add(-2 * time.Minute)
	old.Discovery.ExpiresAt = old.Discovery.ExpiresAt.Add(-2 * time.Minute)
	raw, _ := json.Marshal(old.Discovery)
	if _, e = db.ExecContext(ctx, `UPDATE machine_checkpoints SET discovery=$2,discovery_expires_at=$3 WHERE id=$1`, old.ID, string(raw), old.Discovery.ExpiresAt); e != nil {
		t.Fatal(e)
	}
	next, e := s.NextCheckpoint(ctx, cert)
	if e != nil || next == nil || next.ID != newer.ID {
		t.Fatal("expired oldest monopolized delivery", next, e)
	}
	var held bool
	if e = db.QueryRowContext(ctx, `SELECT released_at IS NULL FROM machine_checkpoint_reservations WHERE checkpoint_id=$1`, old.ID).Scan(&held); e != nil || !held {
		t.Fatal("skip freed hold", e)
	}
	// Scheduling test seeds only the newer row's terminal-cleanup state; command
	// validity and receipt accounting are independently exercised by cleanup tests.
	if _, e = db.ExecContext(ctx, `UPDATE machine_checkpoints SET state='cleaning' WHERE id=$1`, newer.ID); e != nil {
		t.Fatal(e)
	}
	next, e = s.NextCheckpoint(ctx, cert)
	if e != nil || next == nil || next.ID != newer.ID {
		t.Fatal("expired discovery blocked newer cleanup", next, e)
	}
	refreshed, _, e := s.RefreshCheckpointDiscovery(ctx, "operator", execProject, old.ID, old.Discovery.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	next, e = s.NextCheckpoint(ctx, cert)
	if e != nil || next == nil || next.ID != newer.ID || next.State != "cleaning" {
		t.Fatal("cleanup not prioritized", next, e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE machine_checkpoints SET state='retired' WHERE id=$1`, newer.ID); e != nil {
		t.Fatal(e)
	}
	next, e = s.NextCheckpoint(ctx, cert)
	if e != nil || next == nil || next.ID != old.ID || next.Discovery.SHA256() != refreshed.Discovery.SHA256() {
		t.Fatal("refresh did not restore delivery", next, e)
	}
}
