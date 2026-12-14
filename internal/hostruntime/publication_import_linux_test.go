//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func importTestPair(t *testing.T) (*PersistentFleet, *PersistentManager, PublicationRestoreSpec, []byte, []byte) {
	t.Helper()
	root := snapshotProtectedTemp(t)
	s := publicationTestSpec()
	a, b := bytes.Repeat([]byte{1}, 4096), bytes.Repeat([]byte{2}, 4096)
	hash := func(v []byte) string { sum := sha256.Sum256(v); return hex.EncodeToString(sum[:]) }
	s.Source.Snapshot.Root.SHA256 = hash(a)
	s.Source.Snapshot.Data.SHA256 = hash(b)
	s.Restore.ManifestSHA256 = s.Source.Snapshot.SHA256()
	p := Profile{Workspace: root}
	f, m := allocatedImport(t, p, s)
	return f, m, s, a, b
}

func allocatedImport(t *testing.T, p Profile, s PublicationRestoreSpec) (*PersistentFleet, *PersistentManager) {
	t.Helper()
	dir := filepath.Join(p.Workspace, "fleet")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	mp := p
	mp.Workspace = filepath.Join(dir, s.Restore.OperationID)
	mp.UID = 12345
	mp.GID = 12345
	if e := os.Mkdir(mp.Workspace, 0700); e != nil {
		t.Fatal(e)
	}
	m := &PersistentManager{p: mp}
	f := &PersistentFleet{p: p, dir: dir, limits: FleetLimits{UIDBase: 12345, GIDBase: 12345}, managers: map[string]*PersistentManager{s.Restore.OperationID: m}}
	entry := fleetEntry{Version: 1, Owner: s.Restore.OperationID, OperationID: s.Restore.OperationID, CommandSHA256: s.Restore.CommandSHA256, ProfileSHA256: profileHash(p), RuntimeUID: 12345, RuntimeGID: 12345, NetworkMode: s.Restore.NetworkMode, RestoreManifestSHA256: s.Restore.ManifestSHA256}
	if e := writeExclusive(dir, s.Restore.OperationID+".json", entry); e != nil {
		t.Fatal(e)
	}
	if e := snapshotWrite(mp.Workspace, "publication-import.json", PublicationImportStatus{Version: 1, Spec: s, CommandSHA256: s.Restore.CommandSHA256, State: "receiving"}); e != nil {
		t.Fatal(e)
	}
	if e := snapshotWrite(mp.Workspace, "restore.json", snapshotRestoreRecord{Spec: s.Restore, Manifest: s.Source.Snapshot}); e != nil {
		t.Fatal(e)
	}
	if e := allocatePublicationPair(context.Background(), mp, s); e != nil {
		t.Fatal(e)
	}
	return f, m
}

func TestPublicationImportWritesSealIntegrityAndLateWriteFence(t *testing.T) {
	f, _, s, a, b := importTestPair(t)
	ctx := context.Background()
	if _, e := f.SealPublicationRestore(ctx, s); e == nil {
		t.Fatal("missing chunks sealed")
	}
	if e := f.WritePublicationRestoreChunk(ctx, s, "root", 0, a[:100]); e == nil {
		t.Fatal("short chunk")
	}
	if e := f.WritePublicationRestoreChunk(ctx, s, "root", 1, a); e == nil {
		t.Fatal("outside disk")
	}
	if e := f.WritePublicationRestoreChunk(ctx, s, "root", 0, a); e != nil {
		t.Fatal(e)
	}
	if e := f.WritePublicationRestoreChunk(ctx, s, "data", 0, a); e != nil {
		t.Fatal(e)
	}
	if _, e := f.SealPublicationRestore(ctx, s); e == nil {
		t.Fatal("corrupt pair sealed")
	}
	if e := f.WritePublicationRestoreChunk(ctx, s, "data", 0, b); e != nil {
		t.Fatal(e)
	}
	status, e := f.SealPublicationRestore(ctx, s)
	if e != nil || status.State != "prepared" {
		t.Fatal(status, e)
	}
	if e = f.WritePublicationRestoreChunk(ctx, s, "root", 0, a); e == nil {
		t.Fatal("late write accepted")
	}
	replay, e := f.SealPublicationRestore(ctx, s)
	if e != nil || !replay.ValidFor(s) {
		t.Fatal(replay, e)
	}
	restarted := &PersistentFleet{dir: f.dir}
	got, found, e := restarted.LookupPublicationRestore(ctx, s)
	if e != nil || !found || got.State != "prepared" {
		t.Fatal(got, found, e)
	}
	if _, e = os.Stat(filepath.Join(f.p.Workspace, "paired-snapshots")); !os.IsNotExist(e) {
		t.Fatal("fabricated local snapshot", e)
	}
}
func TestPublicationImportRejectsReplacedSourceAndCanceledWrites(t *testing.T) {
	f, m, s, a, _ := importTestPair(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e := f.WritePublicationRestoreChunk(ctx, s, "root", 0, a); e == nil {
		t.Fatal("canceled write")
	}
	path := filepath.Join(m.p.Workspace, "persistent-disks", s.Restore.OperationID, "jails", "firecracker", s.Restore.OperationID, "root", "root.ext4")
	if e := os.Rename(path, path+".old"); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(path, a, 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Chown(path, 12345, 12345); e != nil {
		t.Fatal(e)
	}
	if e := f.WritePublicationRestoreChunk(context.Background(), s, "root", 0, a); e == nil {
		t.Fatal("replacement adopted")
	}
	if _, e := f.SealPublicationRestore(context.Background(), s); e == nil {
		t.Fatal("replacement sealed")
	}
}
