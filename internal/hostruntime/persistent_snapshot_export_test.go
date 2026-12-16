package hostruntime

import (
	"context"
	"errors"
	"fmt"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func exportTestCommand() ExportCommand {
	hash := strings.Repeat("a", 64)
	id := strings.Repeat("b", 32)
	return ExportCommand{Version: 1, PublicationID: id, OperationID: strings.Repeat("c", 32), ProjectID: "project", SnapshotID: strings.Repeat("d", 32), SnapshotManifestSHA256: hash, NodeID: "node", NodeGenerationSHA256: hash, QualifiedProfileSHA256: hash, BackendID: "backend", BackendConfigSHA256: hash, BackendScope: "local", Source: snapshotexport.SourceSpec{ProjectID: "project", SnapshotID: strings.Repeat("d", 32), SourceManifestSHA256: hash, Root: snapshotexport.DiskSpec{Bytes: 4096, SHA256: hash}, Data: snapshotexport.DiskSpec{Bytes: 4096, SHA256: hash}}, StagingMiB: 40, RemoteMiB: 1}
}
func TestSnapshotExportIdentityAndDecision(t *testing.T) {
	c := exportTestCommand()
	if !c.Valid() {
		t.Fatal("fixture")
	}
	d := ExportDecision{Version: 1, PublicationID: c.PublicationID, OperationID: c.OperationID, CommandSHA256: c.SHA256(), Outcome: "canceled"}
	if !d.ValidFor(c) {
		t.Fatal("decision")
	}
	changed := c
	changed.BackendConfigSHA256 = strings.Repeat("e", 64)
	if d.ValidFor(changed) || changed.SHA256() == c.SHA256() {
		t.Fatal("backend substitution")
	}
	d.ManifestSHA256 = strings.Repeat("f", 64)
	if d.ValidFor(c) {
		t.Fatal("canceled artifact")
	}
	d.Outcome = "verified"
	if !d.ValidFor(c) {
		t.Fatal("verified")
	}
	c.Source.Root.Bytes = 1 << 40
	if c.Valid() {
		t.Fatal("overflow")
	}
}
func TestSnapshotExportClosingRetainsFenceUntilLeaseDrains(t *testing.T) {
	ctx := context.Background()
	c := exportTestCommand()
	f := &PersistentFleet{p: Profile{Workspace: t.TempDir()}}
	s := ExportStatus{Version: 1, Command: c, CommandSHA256: c.SHA256(), State: "preparing"}
	if e := writeExport(f.p.Workspace, s); e != nil {
		t.Fatal(e)
	}
	seal := retainedDiskSeal{Bytes: 4096, SHA256: c.Source.Root.SHA256, Device: 1, Inode: 2}
	if e := snapshotWrite(filepath.Join(f.p.Workspace, "snapshot-exports"), c.PublicationID+".seal.json", exportSeal{c.SHA256(), seal, seal}); e != nil {
		t.Fatal(e)
	}
	s.State = "prepared"
	if e := writeExport(f.p.Workspace, s); e != nil {
		t.Fatal(e)
	}
	f.exportLease = make(chan struct{})
	d := ExportDecision{Version: 1, PublicationID: c.PublicationID, OperationID: c.OperationID, CommandSHA256: c.SHA256(), Outcome: "canceled"}
	s, e := f.ReleaseSnapshotExport(ctx, c, d)
	if !errors.Is(e, ErrExportBusy) || s.State != "closing" {
		t.Fatal(s, e)
	}
	if _, e = f.AcquireSnapshotExportChunk(ctx, c, "root", 0); e == nil {
		t.Fatal("closing read")
	}
	if e = snapshotExportReferencesAbsent(f.p.Workspace, c.SnapshotID); e == nil {
		t.Fatal("lost fence")
	}
	if used, e := f.exportUsage(); e != nil || used != 40 {
		t.Fatal(used, e)
	}
	close(f.exportLease)
	f.exportLease = nil
	s, e = f.ReleaseSnapshotExport(ctx, c, d)
	if e != nil || s.State != "released" {
		t.Fatal(s, e)
	}
	if e = snapshotExportReferencesAbsent(f.p.Workspace, c.SnapshotID); e != nil {
		t.Fatal(e)
	}
	if used, e := f.exportUsage(); e != nil || used != 0 {
		t.Fatal(used, e)
	}
	if _, e = f.BeginSnapshotExport(ctx, c); e == nil {
		t.Fatal("reopened")
	}
	if _, e = f.ReleaseSnapshotExport(ctx, c, d); e != nil {
		t.Fatal("replay", e)
	}
	changed := c
	changed.BackendID = "other"
	if _, _, e = f.LookupSnapshotExport(ctx, changed); e == nil {
		t.Fatal("lookup substitution")
	}
}

// Only a prepared export leases a chunk. Every other state is refused as
// recovery-required before the export lease, the role and the index are
// looked at and before any source byte is read: a closing export whose last
// reader still holds the lease is not "busy", and its source is not read again
// (SEC-15 part 4 mutant R10 dropped the state check; the re-check after the
// read still refused the chunk, so only these refusals tell them apart).
func TestSnapshotExportChunkAcquireRefusesEveryStateButPrepared(t *testing.T) {
	ctx := context.Background()
	c := exportTestCommand()
	f := &PersistentFleet{p: Profile{Workspace: t.TempDir()}}
	refused := func(state string) {
		t.Helper()
		held := make(chan struct{})
		saved := f.exportLease
		f.exportLease = held
		if _, e := f.AcquireSnapshotExportChunk(ctx, c, "root", 0); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatalf("%s export with a held lease: %v", state, e)
		}
		select {
		case <-held:
			t.Fatalf("%s export released another lease", state)
		default:
		}
		if f.exportLease != held {
			t.Fatalf("%s export replaced the held lease", state)
		}
		f.exportLease = nil
		for _, q := range []struct {
			role  string
			index int64
		}{{"root", 0}, {"data", 0}, {"swap", 0}, {"root", -1}, {"data", 1 << 40}} {
			if _, e := f.AcquireSnapshotExportChunk(ctx, c, q.role, q.index); !errors.Is(e, ErrRecoveryRequired) {
				t.Fatalf("%s export chunk %s/%d: %v", state, q.role, q.index, e)
			}
			if f.exportLease != nil {
				t.Fatalf("%s export kept a lease after %s/%d", state, q.role, q.index)
			}
		}
		f.exportLease = saved
	}
	refused("absent")
	s := ExportStatus{Version: 1, Command: c, CommandSHA256: c.SHA256(), State: "preparing"}
	if e := writeExport(f.p.Workspace, s); e != nil {
		t.Fatal(e)
	}
	refused("preparing")
	seal := retainedDiskSeal{Bytes: 4096, SHA256: c.Source.Root.SHA256, Device: 1, Inode: 2}
	if e := snapshotWrite(filepath.Join(f.p.Workspace, "snapshot-exports"), c.PublicationID+".seal.json", exportSeal{c.SHA256(), seal, seal}); e != nil {
		t.Fatal(e)
	}
	refused("preparing with a seal")
	s.State = "prepared"
	if e := writeExport(f.p.Workspace, s); e != nil {
		t.Fatal(e)
	}
	// Control: the prepared export reaches the lease and argument checks, so
	// the refusals above came from the state.
	f.exportLease = make(chan struct{})
	if _, e := f.AcquireSnapshotExportChunk(ctx, c, "root", 0); !errors.Is(e, ErrExportBusy) {
		t.Fatal("prepared export with a held lease", e)
	}
	close(f.exportLease)
	f.exportLease = nil
	if _, e := f.AcquireSnapshotExportChunk(ctx, c, "swap", 0); !errors.Is(e, ErrInvalid) {
		t.Fatal("prepared export with another role", e)
	}
	// Release while a reader holds the lease leaves the export closing.
	reader := make(chan struct{})
	f.exportLease = reader
	d := ExportDecision{Version: 1, PublicationID: c.PublicationID, OperationID: c.OperationID, CommandSHA256: c.SHA256(), Outcome: "canceled"}
	if s, e := f.ReleaseSnapshotExport(ctx, c, d); !errors.Is(e, ErrExportBusy) || s.State != "closing" {
		t.Fatal(s, e)
	}
	refused("closing")
	if f.exportLease != reader {
		t.Fatal("closing refusal dropped the reader's lease")
	}
	close(reader)
	f.exportLease = nil
	if s, e := f.ReleaseSnapshotExport(ctx, c, d); e != nil || s.State != "released" {
		t.Fatal(s, e)
	}
	refused("released")
}

func TestSnapshotExportLookupAndMissingReleaseDoNotMutate(t *testing.T) {
	f := &PersistentFleet{p: Profile{Workspace: t.TempDir()}}
	c := exportTestCommand()
	ctx := context.Background()
	if _, ok, e := f.LookupSnapshotExport(ctx, c); ok || e != nil {
		t.Fatal(ok, e)
	}
	d := ExportDecision{Version: 1, PublicationID: c.PublicationID, OperationID: c.OperationID, CommandSHA256: c.SHA256(), Outcome: "verified", ManifestSHA256: strings.Repeat("e", 64)}
	if _, e := f.ReleaseSnapshotExport(ctx, c, d); e == nil {
		t.Fatal("missing release")
	}
	if _, e := os.Stat(filepath.Join(f.p.Workspace, "snapshot-exports")); !os.IsNotExist(e) {
		t.Fatal("lookup created journal", e)
	}
	chunk := &ExportChunk{}
	_ = chunk.Close()
	_ = chunk.Close()
}

func TestSnapshotExportRestartPreservesIntentAndClosedFleetCannotRelease(t *testing.T) {
	c := exportTestCommand()
	ctx := context.Background()
	workspace := t.TempDir()
	original := &PersistentFleet{p: Profile{Workspace: workspace}}
	status := ExportStatus{Version: 1, Command: c, CommandSHA256: c.SHA256(), State: "preparing"}
	if err := writeExport(workspace, status); err != nil {
		t.Fatal(err)
	}
	// A new owner must retain the uncertain intent even without a prepared seal.
	restarted := &PersistentFleet{p: original.p}
	got, found, err := restarted.LookupSnapshotExport(ctx, c)
	if err != nil || !found || got.State != "preparing" {
		t.Fatal(got, found, err)
	}
	if err = snapshotExportReferencesAbsent(workspace, c.SnapshotID); !errors.Is(err, ErrExportBusy) {
		t.Fatal("restart lost fence", err)
	}
	decision := ExportDecision{Version: 1, PublicationID: c.PublicationID, OperationID: c.OperationID, CommandSHA256: c.SHA256(), Outcome: "canceled"}
	original.closed = true
	if _, err = original.ReleaseSnapshotExport(ctx, c, decision); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("closed owner mutated reference", err)
	}
	got, found, err = restarted.LookupSnapshotExport(ctx, c)
	if err != nil || !found || got.State != "preparing" {
		t.Fatal("closed release changed journal", got, found, err)
	}
	if _, err = restarted.ReleaseSnapshotExport(ctx, c, decision); err != nil {
		t.Fatal("current owner cannot cancel uncertain intent", err)
	}
}

func TestSnapshotExportCorruptJournalsKeepDeletionFenced(t *testing.T) {
	for _, kind := range []string{"orphan-seal", "prepared-without-seal", "changed-source-seal", "released-without-closing"} {
		t.Run(kind, func(t *testing.T) {
			c := exportTestCommand()
			workspace := t.TempDir()
			s := ExportStatus{Version: 1, Command: c, CommandSHA256: c.SHA256(), State: "preparing"}
			dir, err := exportDirectory(workspace, true)
			if err != nil {
				t.Fatal(err)
			}
			seal := retainedDiskSeal{Bytes: 4096, SHA256: c.Source.Root.SHA256, Device: 1, Inode: 2}
			if kind != "orphan-seal" {
				if err = writeExport(workspace, s); err != nil {
					t.Fatal(err)
				}
			}
			if kind != "prepared-without-seal" {
				if kind == "changed-source-seal" {
					seal.Bytes++
				}
				if err = snapshotWrite(dir, c.PublicationID+".seal.json", exportSeal{c.SHA256(), seal, seal}); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "prepared-without-seal" {
				s.State = "prepared"
				if err = writeExport(workspace, s); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "released-without-closing" {
				s.State = "released"
				s.Decision = &ExportDecision{Version: 1, PublicationID: c.PublicationID, OperationID: c.OperationID, CommandSHA256: c.SHA256(), Outcome: "canceled"}
				if err = writeExport(workspace, s); err != nil {
					t.Fatal(err)
				}
			}
			if _, err = readExports(workspace); !errors.Is(err, ErrRecoveryRequired) {
				t.Fatal("corruption accepted", err)
			}
			if err = snapshotExportReferencesAbsent(workspace, c.SnapshotID); !errors.Is(err, ErrRecoveryRequired) {
				t.Fatal("corruption released deletion fence", err)
			}
		})
	}
}

func TestSnapshotExportAbsentCancellationIsAtomicTerminalAcrossRestart(t *testing.T) {
	c := exportTestCommand()
	workspace := t.TempDir()
	f := &PersistentFleet{p: Profile{Workspace: workspace}}
	d := ExportDecision{Version: 1, PublicationID: c.PublicationID, OperationID: c.OperationID, CommandSHA256: c.SHA256(), Outcome: "canceled"}
	// Another export's active reader must remain untouched: this identity has
	// never held a source lease and its terminal tombstone cannot release one.
	lease := make(chan struct{})
	f.exportLease = lease
	got, err := f.ReleaseSnapshotExport(context.Background(), c, d)
	if err != nil || got.State != "released" || f.exportLease != lease {
		t.Fatal(got, err)
	}
	select {
	case <-lease:
		t.Fatal("closed another export lease")
	default:
	}
	entries, err := os.ReadDir(filepath.Join(workspace, "snapshot-exports"))
	if err != nil || len(entries) != 1 || entries[0].Name() != c.PublicationID+".canceled-before-begin.json" {
		t.Fatal(entries, err)
	}
	if _, err = os.Stat(filepath.Join(workspace, "paired-snapshots")); !os.IsNotExist(err) {
		t.Fatal("created source state", err)
	}
	restarted := &PersistentFleet{p: f.p}
	replay, err := restarted.ReleaseSnapshotExport(context.Background(), c, d)
	if err != nil || replay.Decision.SHA256() != d.SHA256() {
		t.Fatal(replay, err)
	}
	if _, err = restarted.BeginSnapshotExport(context.Background(), c); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("late Begin", err)
	}
	if _, err = restarted.AcquireSnapshotExportChunk(context.Background(), c, "root", 0); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("late read", err)
	}
	if err = snapshotExportReferencesAbsent(workspace, c.SnapshotID); err != nil {
		t.Fatal("tombstone retained source ref", err)
	}
	if used, err := restarted.exportUsage(); err != nil || used != 0 {
		t.Fatal(used, err)
	}
	changed := c
	changed.BackendID = "different"
	if _, _, err = restarted.LookupSnapshotExport(context.Background(), changed); !errors.Is(err, ErrProfileConflict) {
		t.Fatal("changed command", err)
	}
	verified := d
	verified.Outcome = "verified"
	verified.ManifestSHA256 = strings.Repeat("e", 64)
	if _, err = restarted.ReleaseSnapshotExport(context.Background(), c, verified); !errors.Is(err, ErrProfileConflict) {
		t.Fatal("changed decision", err)
	}
}

func TestSnapshotExportAbsentCancellationRejectsContextUnsafeAndCollidingState(t *testing.T) {
	for _, kind := range []string{"expired", "unsafe-directory", "operation-collision", "mixed-history"} {
		t.Run(kind, func(t *testing.T) {
			c := exportTestCommand()
			workspace := t.TempDir()
			f := &PersistentFleet{p: Profile{Workspace: workspace}}
			d := ExportDecision{Version: 1, PublicationID: c.PublicationID, OperationID: c.OperationID, CommandSHA256: c.SHA256(), Outcome: "canceled"}
			ctx := context.Background()
			switch kind {
			case "expired":
				canceled, cancel := context.WithCancel(ctx)
				cancel()
				ctx = canceled
			case "unsafe-directory":
				dir := filepath.Join(workspace, "snapshot-exports")
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
				// A restrictive umask can turn Mkdir(0755) into the accepted 0700.
				if err := os.Chmod(dir, 0755); err != nil {
					t.Fatal(err)
				}
			case "operation-collision":
				other := c
				other.PublicationID = strings.Repeat("f", 32)
				if err := writeExport(workspace, ExportStatus{Version: 1, Command: other, CommandSHA256: other.SHA256(), State: "preparing"}); err != nil {
					t.Fatal(err)
				}
			case "mixed-history":
				if _, err := f.ReleaseSnapshotExport(ctx, c, d); err != nil {
					t.Fatal(err)
				}
				if err := writeExport(workspace, ExportStatus{Version: 1, Command: c, CommandSHA256: c.SHA256(), State: "preparing"}); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := f.ReleaseSnapshotExport(ctx, c, d); err == nil {
				t.Fatal("accepted", kind)
			}
			if kind == "expired" {
				if _, err := os.Stat(filepath.Join(workspace, "snapshot-exports")); !os.IsNotExist(err) {
					t.Fatal("expired call mutated", err)
				}
			}
		})
	}
}

func TestSnapshotExportAbsentCancellationRetainedIdentityBound(t *testing.T) {
	workspace := t.TempDir()
	f := &PersistentFleet{p: Profile{Workspace: workspace}}
	dir, err := exportDirectory(workspace, true)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 1024; i++ {
		c := exportTestCommand()
		c.PublicationID = fmt.Sprintf("%032x", i)
		c.OperationID = fmt.Sprintf("%032x", i+2048)
		d := ExportDecision{Version: 1, PublicationID: c.PublicationID, OperationID: c.OperationID, CommandSHA256: c.SHA256(), Outcome: "canceled"}
		s := ExportStatus{Version: 1, Command: c, CommandSHA256: c.SHA256(), State: "released", Decision: &d}
		if err = snapshotWrite(dir, c.PublicationID+".canceled-before-begin.json", s); err != nil {
			t.Fatal(err)
		}
	}
	c := exportTestCommand()
	d := ExportDecision{Version: 1, PublicationID: c.PublicationID, OperationID: c.OperationID, CommandSHA256: c.SHA256(), Outcome: "canceled"}
	if _, err = f.ReleaseSnapshotExport(context.Background(), c, d); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("bound bypass", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1024 {
		t.Fatal(len(entries), err)
	}
}
