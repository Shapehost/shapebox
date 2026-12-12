package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/guestbootstrap"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func publicationTestSpec() PublicationRestoreSpec {
	r := snapshotTestRecord()
	id := strings.Repeat("e", 32)
	restore := SnapshotRestoreSpec{SnapshotID: r.Command.SnapshotID, ManifestSHA256: r.Manifest.SHA256(), ProjectID: r.Command.ProjectID, OperationID: id, CommandSHA256: strings.Repeat("f", 64), NetworkMode: "isolated_no_nic", Identity: guestbootstrap.RestoreIdentity{Version: 1, SnapshotID: r.Command.SnapshotID, MachineID: id, OperationID: id, Nonce: strings.Repeat("1", 64)}}
	return PublicationRestoreSpec{Restore: restore, Source: PublicationRestoreSource{PublicationID: strings.Repeat("2", 32), PublicationManifestSHA256: strings.Repeat("3", 64), BackendID: "local-lab", BackendConfigSHA256: strings.Repeat("4", 64), BackendScope: "local", Snapshot: r.Manifest}}
}
func TestPublicationRestoreBindingsAndReceiptOnlyLookup(t *testing.T) {
	s := publicationTestSpec()
	if !s.Valid() || s.Source.SourceSpec().Validate() != nil {
		t.Fatal("fixture")
	}
	for _, change := range []func(*PublicationRestoreSpec){func(s *PublicationRestoreSpec) { s.Source.BackendScope = "durable" }, func(s *PublicationRestoreSpec) { s.Restore.ProjectID = "other" }, func(s *PublicationRestoreSpec) { s.Source.Snapshot.Root.Bytes++ }, func(s *PublicationRestoreSpec) { s.Restore.Identity.OperationID = strings.Repeat("9", 32) }} {
		bad := s
		change(&bad)
		if bad.Valid() {
			t.Fatal("changed binding accepted")
		}
	}
	root := t.TempDir()
	f := &PersistentFleet{dir: filepath.Join(root, "fleet")}
	if _, found, e := f.LookupPublicationRestore(context.Background(), s); e != nil || found {
		t.Fatal(found, e)
	}
	if _, e := os.Stat(f.dir); !os.IsNotExist(e) {
		t.Fatal("lookup created state", e)
	}
}
func TestPublicationPreparedCrashBoundarySealsWrites(t *testing.T) {
	s := publicationTestSpec()
	work := t.TempDir()
	status := PublicationImportStatus{Version: 1, Spec: s, CommandSHA256: s.Restore.CommandSHA256, State: "receiving"}
	if e := snapshotWrite(work, "publication-import.json", status); e != nil {
		t.Fatal(e)
	}
	r := snapshotRestoreRecord{Spec: s.Restore, Manifest: s.Source.Snapshot}
	if e := snapshotWrite(work, "restore-prepared.json", r); e != nil {
		t.Fatal(e)
	}
	// Crash before publication-import-prepared must never reopen writes.
	ws, e := pinPublicationRoot(work)
	if e != nil {
		t.Fatal(e)
	}
	defer ws.Close()
	recovered, e := readPublicationImport(ws)
	if e != nil || recovered.State != "prepared" || !recovered.ValidFor(s) {
		t.Fatal(recovered, e)
	}
}

func TestPublicationBeginRejectsArtifactPinsBeforeAllocating(t *testing.T) {
	s := publicationTestSpec()
	workspace := t.TempDir()
	f := &PersistentFleet{p: Profile{Workspace: workspace, Initrd: &Artifact{Path: "/not-opened", SHA256: strings.Repeat("8", 64)}}, dir: filepath.Join(workspace, "fleet")}
	if _, e := f.BeginPublicationRestore(context.Background(), s); e == nil {
		t.Fatal("mismatched artifact pins accepted")
	}
	if entries, e := os.ReadDir(workspace); e != nil || len(entries) != 0 {
		t.Fatal("pin failure created state", entries, e)
	}
}

func TestFleetCloseWaitsForImportSealBeforeReleasingOwnership(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	lease := make(chan struct{})
	lock, e := os.CreateTemp(t.TempDir(), "fleet-lock-")
	if e != nil {
		t.Fatal(e)
	}
	f := &PersistentFleet{ctx: ctx, cancel: cancel, publicationImportLease: lease, lock: lock}
	done := make(chan error, 1)
	go func() { done <- f.Close() }()
	<-ctx.Done() // Close has canceled ongoing import hashing.
	select {
	case e := <-done:
		t.Fatal("closed before import drained", e)
	default:
	}
	f.mu.Lock()
	retained := f.lock == lock
	f.mu.Unlock()
	if !retained {
		t.Fatal("released owner lock before import drained")
	}
	if _, e = lock.Stat(); e != nil {
		t.Fatal("closed file before import drained", e)
	}
	close(lease)
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("close did not complete after import drained")
	}
	if _, e = lock.Stat(); e == nil {
		t.Fatal("ownership lock not closed after import drained")
	}
}
