//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSnapshotExportBoundedReadPinsOriginalInode(t *testing.T) {
	c := exportTestCommand()
	workspace := snapshotProtectedTemp(t)
	dir, e := snapshotDirectory(workspace)
	if e != nil {
		t.Fatal(e)
	}
	pairdir := filepath.Join(dir, c.SnapshotID)
	if e = os.Mkdir(pairdir, 0700); e != nil {
		t.Fatal(e)
	}
	bytes := make([]byte, 4096)
	bytes[0] = 17
	c.Source.Root.SHA256 = exportBytesHash(bytes)
	c.Source.Data.SHA256 = c.Source.Root.SHA256
	for _, role := range []string{"root", "data"} {
		if e = os.WriteFile(filepath.Join(pairdir, role+".ext4"), bytes, 0600); e != nil {
			t.Fatal(e)
		}
	}
	fd, e := snapshotOpenDir(dir, c.SnapshotID)
	if e != nil {
		t.Fatal(e)
	}
	// A directory opened by snapshotOpenDir may be wrapped safely for closing here.
	handle := os.NewFile(uintptr(fd), "pair")
	defer handle.Close()
	root, rs, e := snapshotDisk(fd, "root.ext4")
	if e != nil {
		t.Fatal(e)
	}
	root.Close()
	data, ds, e := snapshotDisk(fd, "data.ext4")
	if e != nil {
		t.Fatal(e)
	}
	data.Close()
	rs.SHA256 = c.Source.Root.SHA256
	ds.SHA256 = c.Source.Data.SHA256
	pair := snapshotPairSeal{Root: rs, Data: ds, ManifestSHA256: c.SnapshotManifestSHA256}
	if e = snapshotWrite(pairdir, "seals.json", pair); e != nil {
		t.Fatal(e)
	}
	s := ExportStatus{Version: 1, Command: c, CommandSHA256: c.SHA256(), State: "preparing"}
	if e = writeExport(workspace, s); e != nil {
		t.Fatal(e)
	}
	if e = saveExportSeal(workspace, c); e != nil {
		t.Fatal(e)
	}
	s.State = "prepared"
	if e = writeExport(workspace, s); e != nil {
		t.Fatal(e)
	}
	f := &PersistentFleet{p: Profile{Workspace: workspace}}
	ctx := context.Background()
	chunk, e := f.AcquireSnapshotExportChunk(ctx, c, "root", 0)
	if e != nil {
		t.Fatal(e)
	}
	if len(chunk.Bytes) != 4096 || chunk.Bytes[0] != 17 || chunk.SHA256 != c.Source.Root.SHA256 {
		t.Fatal("wrong chunk")
	}
	if _, e = f.AcquireSnapshotExportChunk(ctx, c, "data", 0); !errors.Is(e, ErrExportBusy) {
		t.Fatal("second lease", e)
	}
	chunk.Close()
	chunk.Close()
	if _, e = f.AcquireSnapshotExportChunk(ctx, c, "root", 1); e == nil {
		t.Fatal("outside source")
	}
	if e = os.Rename(filepath.Join(pairdir, "root.ext4"), filepath.Join(workspace, "old-root")); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(pairdir, "root.ext4"), bytes, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = f.AcquireSnapshotExportChunk(ctx, c, "root", 0); e == nil {
		t.Fatal("inode replacement accepted")
	}
}

func TestSnapshotExportBeginReadsReplaysAndReleasesRealPair(t *testing.T) {
	ctx := context.Background()
	dir, owner, record := snapshotPairFixture(t)
	workspace := filepath.Dir(dir)
	fleetProfile := Profile{Workspace: workspace}
	record.Command.QualifiedProfileSHA256 = profileHash(fleetProfile)
	record.Manifest.Command = record.Command
	if err := publishSnapshotPairWithClone(ctx, dir, owner, record, snapshotCopyClone); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{".intent.json", ".ready.json"} {
		if err := snapshotWrite(dir, record.Command.SnapshotID+suffix, record); err != nil {
			t.Fatal(err)
		}
	}
	fleetDir := filepath.Join(workspace, "fleet")
	if err := os.Mkdir(fleetDir, 0700); err != nil {
		t.Fatal(err)
	}
	f := &PersistentFleet{p: fleetProfile, dir: fleetDir, limits: FleetLimits{DiskMiB: 41}}
	m := record.Manifest
	c := exportTestCommand()
	c.SnapshotID = record.Command.SnapshotID
	c.ProjectID = record.Command.ProjectID
	c.NodeID = record.Command.SourceNodeID
	c.NodeGenerationSHA256 = record.Command.SourceNodeGenerationSHA256
	c.QualifiedProfileSHA256 = record.Command.QualifiedProfileSHA256
	c.SnapshotManifestSHA256 = m.SHA256()
	c.Source = snapshotexport.SourceSpec{ProjectID: c.ProjectID, SnapshotID: c.SnapshotID, SourceManifestSHA256: c.SnapshotManifestSHA256, Root: snapshotexport.DiskSpec{Bytes: m.Root.Bytes, SHA256: m.Root.SHA256}, Data: snapshotexport.DiskSpec{Bytes: m.Data.Bytes, SHA256: m.Data.SHA256}}
	state, err := f.BeginSnapshotExport(ctx, c)
	if err != nil || state.State != "prepared" {
		t.Fatal("begin", state, err)
	}
	state, err = f.BeginSnapshotExport(ctx, c)
	if err != nil || state.State != "prepared" {
		t.Fatal("replay", state, err)
	}
	if used, err := f.exportUsage(); err != nil || used != 40 {
		t.Fatal("staging", used, err)
	}
	deletion := record.Command
	deletion.Action = "delete"
	deletion.OperationID = strings.Repeat("e", 32)
	deletion.SnapshotManifestSHA256 = m.SHA256()
	if _, err = f.Snapshot(ctx, deletion); !errors.Is(err, ErrExportBusy) {
		t.Fatal("live export permitted delete", err)
	}
	chunk, err := f.AcquireSnapshotExportChunk(ctx, c, "root", 0)
	if err != nil {
		t.Fatal(err)
	}
	if chunk.SHA256 != m.Root.SHA256 || int64(len(chunk.Bytes)) != m.Root.Bytes {
		t.Fatal("source bytes differ")
	}
	decision := ExportDecision{Version: 1, PublicationID: c.PublicationID, OperationID: c.OperationID, CommandSHA256: c.SHA256(), Outcome: "canceled"}
	state, err = f.ReleaseSnapshotExport(ctx, c, decision)
	if !errors.Is(err, ErrExportBusy) || state.State != "closing" {
		t.Fatal("lease not fenced", state, err)
	}
	chunk.Close()
	state, err = f.ReleaseSnapshotExport(ctx, c, decision)
	if err != nil || state.State != "released" {
		t.Fatal("release", state, err)
	}
	if _, err = f.Snapshot(ctx, deletion); err != nil {
		t.Fatal("released pair cannot delete", err)
	}
	if _, err = f.BeginSnapshotExport(ctx, c); err == nil {
		t.Fatal("terminal identity reopened")
	}
}
