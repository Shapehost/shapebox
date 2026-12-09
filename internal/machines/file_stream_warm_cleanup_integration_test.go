//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"strings"
	"sync"
	"testing"
	"time"
)

func warmCleanupResumeAttempt(t *testing.T, s *Store, ctx context.Context, cert *x509.Certificate, current Command, key string) (Command, hostruntime.ResumeResult) {
	t.Helper()
	r, _, e := s.Suspend(ctx, "operator", execProject, current.MachineID, key)
	if e != nil {
		t.Fatal("suspend", e)
	}
	h := strings.Repeat("e", 64)
	compat := checkpoint.Compatibility{Architecture: "amd64", HostID: "lab", HostBootID: "01234567-89ab-cdef-0123-456789abcdee", HostKernel: "6.8", CPUFingerprintSHA256: h, MicrocodeFingerprintSHA256: h, FirecrackerVersion: "1.16.0", JailerVersion: "1.16.0", DeviceLayoutSHA256: h}
	d := hostruntime.CheckpointDiscoveryResult{Version: 1, Discovery: r.Discovery, RequestSHA256: r.Discovery.SHA256(), Compatibility: compat, ProfileSHA256: r.Discovery.Source.ProfileSHA256, GuestBootID: r.Discovery.Source.GuestBootID, ObservedAt: r.Discovery.IssuedAt}
	if current.Template.NetworkMode == "restricted_ipv4_egress" {
		d.Network = &checkpoint.NetworkSnapshot{AgentEpoch: strings.Repeat("b", 32), IfIndex: 2, Config: networkCleanupConfig(1)}
		if current.CheckpointResume != nil {
			var raw []byte
			if e = s.db.QueryRowContext(ctx, `SELECT resume_receipt FROM machine_checkpoints WHERE resume_operation_id=$1`, current.OperationID).Scan(&raw); e != nil {
				t.Fatal(e)
			}
			var previous hostruntime.ResumeResult
			if json.Unmarshal(raw, &previous) != nil || !previous.ValidFor(*current.CheckpointResume) || previous.Status.Evidence.CheckpointNetwork == nil {
				t.Fatal("previous accepted network resume")
			}
			proof := previous.Status.Evidence.CheckpointNetwork
			d.Network = &checkpoint.NetworkSnapshot{AgentEpoch: proof.Request.AgentEpoch, IfIndex: proof.Acknowledgement.Observed.IfIndex, Config: proof.Request.TargetConfig, RebindSequence: proof.Request.Generation}
		}
	}
	r, _, e = s.CompleteCheckpointDiscovery(ctx, cert, d)
	if e != nil {
		t.Fatal("discovery complete", key, e)
	}
	sc := *r.SuspendCommand
	manifest := checkpoint.Manifest{Network: sc.Network, Version: 1, Kind: "execution", Durability: "local-only", SnapshotType: "full", CheckpointID: r.ID, Source: sc.ManifestSource(), Compatibility: compat, Resources: sc.Resources, CreatedAt: sc.IssuedAt, Artifacts: checkpoint.Artifacts{Root: checkpoint.Artifact{Bytes: 64 << 20, SHA256: h}, Data: checkpoint.Artifact{Bytes: 64 << 20, SHA256: h}, Memory: checkpoint.Artifact{Bytes: sc.Resources.MemoryMiB << 20, SHA256: h}, State: checkpoint.Artifact{Bytes: 4096, SHA256: h}}}
	suspended := hostruntime.SuspendResult{Version: 1, Command: sc, Manifest: manifest, SourceExit: checkpoint.ExitProof{Runtime: checkpoint.RuntimeIdentity{OperationID: current.OperationID, CommandSHA256: current.SHA256(), HostBootID: compat.HostBootID, PID: 100, StartTicks: 1, CgroupDevice: 1, CgroupInode: 1}, ReceiptSHA256: h, ExitedAt: sc.IssuedAt}, CompletedAt: sc.IssuedAt}
	if _, _, e = s.CompleteSuspend(ctx, cert, suspended); e != nil {
		t.Fatal("suspend complete", key, e)
	}
	r, _, e = s.Resume(ctx, "operator", execProject, current.MachineID, key)
	if e != nil {
		t.Fatal("resume admission", key, e)
	}
	current = *r.ResumeCommand
	if _, e = s.AuthorizeResume(ctx, cert, r.ID, current.SHA256()); e != nil {
		t.Fatal("resume authorize", key, e)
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
	if rc.Manifest.Network != nil {
		report.Status.NetworkMode = "restricted_ipv4_egress"
		report.Status.Evidence.Network = fullNetworkProof()
		report.Status.Evidence.NetworkRebind = true
		report.Status.Evidence.CheckpointNetwork = networkCleanupResumeProof(rc)
	}
	resumed := hostruntime.ResumeResult{Version: 1, Command: rc, Status: report.Status, Runtime: checkpoint.RuntimeIdentity{OperationID: current.OperationID, CommandSHA256: current.SHA256(), HostBootID: compat.HostBootID, PID: 200, StartTicks: 2, CgroupDevice: 1, CgroupInode: 2}, CompletedAt: rc.IssuedAt}
	if !resumed.ValidFor(rc) {
		t.Fatal("resume fixture")
	}
	return current, resumed
}
func warmCleanupCycle(t *testing.T, s *Store, ctx context.Context, cert *x509.Certificate, current Command, key string) Command {
	t.Helper()
	current, result := warmCleanupResumeAttempt(t, s, ctx, cert, current, key)
	if _, _, e := s.CompleteResume(ctx, cert, result); e != nil {
		t.Fatal(e)
	}
	return current
}

func TestFileTransferWarmCleanupReceiptChainAndHolds(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	p, r, input := warmCleanupTransfer(t, s, db, ctx, cert, start)

	original := *r.Command
	var err error
	current := warmCleanupCycle(t, s, ctx, cert, start, "warm-one")
	current = warmCleanupCycle(t, s, ctx, cert, current, "warm-two")
	for _, scope := range []string{executiongrant.FileStreamPrepareScope, executiongrant.FileStreamWriteScope, executiongrant.FileStreamReadScope, executiongrant.FileStreamCommitScope} {
		if _, _, err = s.AuthorizeFileTransfer(ctx, p, execProject, start.MachineID, r.ID, scope, ""); err == nil {
			t.Fatalf("old data authority accepted: %s", scope)
		}
	}
	if _, err = s.IssueFileTransferTicket(ctx, p, execProject, start.MachineID, r.ID); err == nil {
		t.Fatal("old ticket accepted")
	}
	if _, err = s.ReleaseFileTransfer(ctx, p, execProject, start.MachineID, r.ID); err != nil {
		t.Fatal(err)
	}
	cleanup, grant, err := s.AuthorizeFileTransfer(ctx, p, execProject, start.MachineID, r.ID, executiongrant.FileStreamReleaseScope, "")
	if err != nil || cleanup.WarmCleanup == nil {
		t.Fatal("warm grant", err)
	}
	w := *cleanup.WarmCleanup
	system, systemGrant, systemErr := s.FileTransferCleanup(ctx)
	if systemErr != nil || system.WarmCleanup == nil || system.ID != r.ID || executiongrant.VerifyFileStreamWarmFor(s.signer.PublicKey(), systemGrant, executiongrant.FileStreamWarmReleaseScope, *system.WarmCleanup, systemGrant.Payload.IssuedAt) != nil {
		t.Fatal("system warm cleanup", systemErr)
	}
	if len(w.Chain) != 2 || w.Command != original || w.Target.StartOperationID != current.OperationID || executiongrant.VerifyFileStreamWarmFor(s.signer.PublicKey(), grant, executiongrant.FileStreamWarmReleaseScope, w, grant.Payload.IssuedAt) != nil {
		t.Fatal("wrong warm binding")
	}
	if _, _, err = s.CreateFileTransfer(ctx, p, execProject, start.MachineID, "blocked-new", input); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatal("grant prematurely freed hold", err)
	}
	// Missing exact completed receipt makes a historical grant impossible.
	var saved []byte
	if err = db.QueryRowContext(ctx, `SELECT resume_receipt FROM machine_checkpoints WHERE id=$1`, w.Chain[0].CheckpointID).Scan(&saved); err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, `UPDATE machine_checkpoints SET resume_receipt=NULL WHERE id=$1`, w.Chain[0].CheckpointID); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.AuthorizeFileTransfer(ctx, p, execProject, start.MachineID, r.ID, executiongrant.FileStreamLookupScope, ""); !errors.Is(err, ErrConflict) {
		t.Fatal("missing receipt accepted", err)
	}
	if _, _, e := s.FileTransferCleanup(ctx); !errors.Is(e, ErrConflict) {
		t.Fatal("system cleanup accepted missing chain", e)
	}
	var attempted bool
	if e := db.QueryRowContext(ctx, `SELECT cleanup_attempt_at IS NOT NULL AND body->>'phase'='releasing' AND NOT(body ? 'receipt') FROM file_transfers WHERE id=$1`, r.ID).Scan(&attempted); e != nil || !attempted {
		t.Fatal("unavailable cleanup lost hold or retry rotation", e)
	}
	if _, err = db.ExecContext(ctx, `UPDATE machine_checkpoints SET resume_receipt=$2 WHERE id=$1`, w.Chain[0].CheckpointID, string(saved)); err != nil {
		t.Fatal(err)
	}
	// Only the exact old-command terminal receipt releases its hold.
	ch, _ := original.SHA256()
	receipt := fs.Receipt{Version: 2, TransferID: r.ID, CommandSHA256: ch, State: "released", CompletedAt: time.Now().UTC()}
	bad := receipt
	bad.CommandSHA256 = strings.Repeat("f", 64)
	if _, err = s.CompleteFileTransferStatus(ctx, cert, executiongrant.FileStreamReleaseScope, fs.Status{Command: original, State: "released", Receipt: &bad}); err == nil {
		t.Fatal("wrong receipt accepted")
	}
	done, err := s.CompleteFileTransferStatus(ctx, cert, executiongrant.FileStreamReleaseScope, fs.Status{Command: original, State: "released", Receipt: &receipt})
	if err != nil || done.Phase != "released" {
		t.Fatal(err)
	}
	type admission struct {
		transfer FileTransfer
		err      error
	}
	results := make(chan admission, 2)
	for _, key := range []string{"new-one", "new-two"} {
		go func(key string) {
			v, _, e := s.CreateFileTransfer(ctx, p, execProject, start.MachineID, key, input)
			results <- admission{v, e}
		}(key)
	}
	var newer FileTransfer
	accepted := 0
	refused := 0
	for i := 0; i < 2; i++ {
		result := <-results
		if result.err == nil {
			accepted++
			newer = result.transfer
		} else if errors.Is(result.err, ErrQuotaExceeded) {
			refused++
		} else {
			t.Fatal(result.err)
		}
	}
	if accepted != 1 || refused != 1 {
		t.Fatal("concurrent capacity admission", accepted, refused)
	}
	if _, err = s.CompleteFileTransferStatus(ctx, cert, executiongrant.FileStreamReleaseScope, fs.Status{Command: original, State: "released", Receipt: &receipt}); err != nil {
		t.Fatal("release replay", err)
	}
	live, err := s.GetFileTransfer(ctx, p, execProject, start.MachineID, newer.ID)
	if err != nil || live.Phase != "pending_discovery" {
		t.Fatal("old release changed current hold", err)
	}
	if _, _, err = s.CreateFileTransfer(ctx, p, execProject, start.MachineID, "blocked-again", input); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatal("old replay released new hold", err)
	}
	var count int
	if err = db.QueryRowContext(ctx, `SELECT count(*) FROM machine_checkpoint_reservations WHERE released_at IS NULL`).Scan(&count); err != nil || count != 2 {
		t.Fatal("file cleanup changed checkpoint storage", count, err)
	}
}

func warmCleanupTransfer(t *testing.T, s *Store, db *sql.DB, ctx context.Context, cert *x509.Certificate, start Command) (auth.Principal, FileTransfer, FileTransferInput) {
	t.Helper()
	p := terminalTestPrincipal(t, db, ctx, "operator")
	input := FileTransferInput{Action: "put", Name: "warm.bin", Size: 65536, ContentSHA256: strings.Repeat("a", 64)}
	r, _, err := s.CreateFileTransfer(ctx, p, execProject, start.MachineID, "old", input)
	if err != nil {
		t.Fatal(err)
	}
	d, _, err := s.FileTransferDiscovery(ctx, p, execProject, start.MachineID, r.ID)
	if err != nil {
		t.Fatal(err)
	}
	hash, _ := d.SHA256()
	// Match the actual source boot accepted by the checkpoint fixture.
	var boot string
	if err = db.QueryRowContext(ctx, `SELECT report->'status'->>'guest_boot_id' FROM machine_runtime_observations WHERE operation_id=$1`, start.OperationID).Scan(&boot); err != nil {
		t.Fatal(err)
	}
	r, err = s.CompleteFileTransferDiscovery(ctx, cert, fs.DiscoveryResult{Version: 2, Discovery: d, RequestSHA256: hash, GuestBootID: boot, AgentEpoch: strings.Repeat("b", 32)})
	if err != nil {
		t.Fatal(err)
	}
	return p, r, input
}

func TestFileTransferWarmCleanupConcurrentSuspendRetainsHold(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	p, r, input := warmCleanupTransfer(t, s, db, ctx, cert, start)
	current := warmCleanupCycle(t, s, ctx, cert, start, "cycle")
	if _, err := s.ReleaseFileTransfer(ctx, p, execProject, start.MachineID, r.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.AuthorizeFileTransfer(ctx, p, execProject, start.MachineID, r.ID, executiongrant.FileStreamReleaseScope, ""); err != nil {
		t.Fatal(err)
	}
	gate := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	var grantErr, suspendErr error
	go func() {
		defer wg.Done()
		<-gate
		_, _, grantErr = s.AuthorizeFileTransfer(ctx, p, execProject, start.MachineID, r.ID, executiongrant.FileStreamReleaseScope, "")
	}()
	go func() {
		defer wg.Done()
		<-gate
		_, _, suspendErr = s.Suspend(ctx, "operator", execProject, start.MachineID, "race-suspend")
	}()
	close(gate)
	wg.Wait()
	if suspendErr != nil {
		t.Fatal(suspendErr)
	}
	if grantErr != nil && !errors.Is(grantErr, ErrConflict) {
		t.Fatal("unexpected grant race", grantErr)
	}
	held, err := s.GetFileTransfer(ctx, p, execProject, start.MachineID, r.ID)
	if err != nil || held.Phase != "releasing" || held.Receipt != nil {
		t.Fatal("grant or suspension released transfer", err)
	}
	if _, _, err = s.AuthorizeFileTransfer(ctx, p, execProject, start.MachineID, r.ID, executiongrant.FileStreamLookupScope, ""); !errors.Is(err, ErrConflict) {
		t.Fatal("suspending target accepted", err)
	}
	// An exact historical release already obtained before suspension can still
	// complete. It cannot mutate machine lifecycle or checkpoint storage.
	h, _ := r.Command.SHA256()
	receipt := fs.Receipt{Version: 2, TransferID: r.ID, CommandSHA256: h, State: "released", CompletedAt: time.Now().UTC()}
	if _, err = s.CompleteFileTransferStatus(ctx, cert, executiongrant.FileStreamReleaseScope, fs.Status{Command: *r.Command, State: "released", Receipt: &receipt}); err != nil {
		t.Fatal(err)
	}
	var operation, desired string
	if err = db.QueryRowContext(ctx, `SELECT current_operation_id,desired_state FROM machines WHERE id=$1`, start.MachineID).Scan(&operation, &desired); err != nil || operation != current.OperationID || desired != "suspended" {
		t.Fatal("cleanup rewrote lifecycle", err)
	}
	if _, _, err = s.CreateFileTransfer(ctx, p, execProject, start.MachineID, "still-suspending", input); err == nil {
		t.Fatal("fresh transfer admitted during suspension")
	}
}
