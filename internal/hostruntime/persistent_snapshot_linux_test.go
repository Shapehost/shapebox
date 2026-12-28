//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func snapshotProtectedTemp(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root-owned namespace required")
	}
	dir, e := os.MkdirTemp("/root", "snapshot-test-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}
func snapshotCopyClone(dest, source int) error {
	src, e := unix.Dup(source)
	if e != nil {
		return e
	}
	dst, e := unix.Dup(dest)
	if e != nil {
		unix.Close(src)
		return e
	}
	in := os.NewFile(uintptr(src), "source")
	out := os.NewFile(uintptr(dst), "dest")
	defer in.Close()
	defer out.Close()
	_, e = io.Copy(out, in)
	return e
}
func snapshotPairFixture(t *testing.T) (string, Profile, snapshotRecord) {
	t.Helper()
	work := snapshotProtectedTemp(t)
	p := Profile{Workspace: filepath.Join(work, "owner"), UID: 12345, GID: 12345}
	if e := os.Mkdir(p.Workspace, 0700); e != nil {
		t.Fatal(e)
	}
	r := snapshotTestRecord()
	fd, e := makeRestartJail(p, r.Command.SourceStartOperationID)
	if e != nil {
		t.Fatal(e)
	}
	defer unix.Close(fd)
	for i, name := range []string{"root.ext4", "data.ext4"} {
		f, e := unix.Openat(fd, name, unix.O_CREAT|unix.O_EXCL|unix.O_RDWR, 0600)
		if e != nil {
			t.Fatal(e)
		}
		file := os.NewFile(uintptr(f), name)
		file.Write([]byte{byte(i + 1), 2, 3, 4})
		file.Chown(int(p.UID), int(p.GID))
		file.Close()
	}
	root, data, e := sealRetainedPair(context.Background(), p, r.Command.SourceStartOperationID)
	if e != nil {
		t.Fatal(e)
	}
	r.Root = root
	r.Data = data
	r.Manifest.Root = SnapshotDisk{root.Bytes, root.SHA256}
	r.Manifest.Data = SnapshotDisk{data.Bytes, data.SHA256}
	dir, e := snapshotDirectory(work)
	if e != nil {
		t.Fatal(e)
	}
	return dir, p, r
}
func TestSnapshotPairCopiesIndependentlyReplaysAndRejectsSubstitution(t *testing.T) {
	dir, p, r := snapshotPairFixture(t)
	ctx := context.Background()
	calls := 0
	clone := func(a, b int) error { calls++; return snapshotCopyClone(a, b) }
	if e := publishSnapshotPairWithClone(ctx, dir, p, r, clone); e != nil {
		t.Fatal(e)
	}
	if calls != 2 {
		t.Fatal("pair not copied")
	}
	if e := publishSnapshotPairWithClone(ctx, dir, p, r, clone); e != nil || calls != 2 {
		t.Fatal("replay cloned again", e)
	}
	// Source deletion cannot remove the independent pair.
	if e := removePersistentOwned(p.Workspace, r.Command.SourceStartOperationID); e != nil {
		t.Fatal(e)
	}
	if e := verifySnapshotPair(ctx, dir, r); e != nil {
		t.Fatal("source deletion affected snapshot", e)
	}
	path := filepath.Join(dir, r.Command.SnapshotID, "root.ext4")
	data, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(path, filepath.Join(filepath.Dir(dir), "old-root")); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, data, 0600); e != nil {
		t.Fatal(e)
	}
	if e = verifySnapshotPair(ctx, dir, r); e == nil {
		t.Fatal("same content replacement inode accepted")
	}
	if e = deleteSnapshotPair(ctx, dir, r); e == nil {
		t.Fatal("replacement deleted")
	}
}
func TestSnapshotCloneCrashRetainsUncertaintyAndNoOverwrite(t *testing.T) {
	dir, p, r := snapshotPairFixture(t)
	fail := errors.New("simulated clone crash")
	calls := 0
	clone := func(a, b int) error {
		calls++
		if calls == 2 {
			return fail
		}
		return snapshotCopyClone(a, b)
	}
	if e := publishSnapshotPairWithClone(context.Background(), dir, p, r, clone); !errors.Is(e, fail) {
		t.Fatal(e)
	}
	if _, e := os.Stat(filepath.Join(dir, r.Command.SnapshotID, "seals.json")); !os.IsNotExist(e) {
		t.Fatal("partial pair published")
	}
	if e := publishSnapshotPairWithClone(context.Background(), dir, p, r, snapshotCopyClone); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("partial target silently overwritten", e)
	}
}
func TestSnapshotDeletionReplaysPartialAbsenceButRefusesChangedInode(t *testing.T) {
	dir, p, r := snapshotPairFixture(t)
	ctx := context.Background()
	if e := publishSnapshotPairWithClone(ctx, dir, p, r, snapshotCopyClone); e != nil {
		t.Fatal(e)
	}
	if e := os.Remove(filepath.Join(dir, r.Command.SnapshotID, "root.ext4")); e != nil {
		t.Fatal(e)
	}
	if e := deleteSnapshotPair(ctx, dir, r); e != nil {
		t.Fatal("partial absence replay", e)
	}
	if e := deleteSnapshotPair(ctx, dir, r); e != nil {
		t.Fatal("exact replay", e)
	}
}

func TestSnapshotLookupHistoricalExactTerminalOnly(t *testing.T) {
	dir, p, r := snapshotPairFixture(t)
	ctx := context.Background()
	f := PersistentFleet{p: Profile{Workspace: filepath.Dir(dir)}}
	if e := snapshotWrite(dir, r.Command.SnapshotID+".intent.json", r); e != nil {
		t.Fatal(e)
	}
	if _, found, e := f.LookupSnapshot(ctx, r.Command); e != nil || found {
		t.Fatal("intent became terminal", found, e)
	}
	if e := publishSnapshotPairWithClone(ctx, dir, p, r, snapshotCopyClone); e != nil {
		t.Fatal(e)
	}
	if _, found, e := f.LookupSnapshot(ctx, r.Command); e != nil || found {
		t.Fatal("pair without ready became terminal", found, e)
	}
	if e := snapshotWrite(dir, r.Command.SnapshotID+".ready.json", r); e != nil {
		t.Fatal(e)
	}
	// A changed current profile is irrelevant to exact historical receipt replay.
	f.p.Kernel.SHA256 = "new qualification"
	out, found, e := f.LookupSnapshot(ctx, r.Command)
	if e != nil || !found || out.ValidateFor(r.Command) != nil {
		t.Fatal("historical lookup", found, e)
	}
	bad := r.Command
	bad.SourceGeneration++
	if _, _, e = f.LookupSnapshot(ctx, bad); e == nil {
		t.Fatal("changed command accepted")
	}
	del := r.Command
	del.Action = "delete"
	del.OperationID = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	del.SnapshotManifestSHA256 = r.Manifest.SHA256()
	if e = snapshotWrite(dir, del.SnapshotID+".delete.json", del); e != nil {
		t.Fatal(e)
	}
	if _, _, e = f.LookupSnapshot(ctx, r.Command); e == nil {
		t.Fatal("deleting snapshot replayed as usable")
	}
	if _, found, e = f.LookupSnapshot(ctx, del); e != nil || found {
		t.Fatal("delete intent terminal", found, e)
	}
	if e = deleteSnapshotPair(ctx, dir, r); e != nil {
		t.Fatal(e)
	}
	if e = snapshotWrite(dir, del.SnapshotID+".deleted.json", del); e != nil {
		t.Fatal(e)
	}
	out, found, e = f.LookupSnapshot(ctx, del)
	if e != nil || !found || out.ValidateFor(del) != nil {
		t.Fatal("deleted replay", found, e)
	}
	if e = os.WriteFile(filepath.Join(dir, r.Command.SnapshotID, "root.ext4"), []byte("unexpected"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, _, e = f.LookupSnapshot(ctx, del); e == nil {
		t.Fatal("resurrected disk accepted as deleted")
	}
}

type snapshotStageHandler struct {
	slog.Handler
	check func(slog.Record)
}

func (h snapshotStageHandler) Handle(_ context.Context, r slog.Record) error {
	if r.Message == "snapshot_capture_failed" {
		h.check(r)
	}
	return nil
}

func TestSnapshotCaptureUsesQualificationLaneProfile(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy", true: "qualification-lane"}[enabled], func(t *testing.T) {
			f := fleetTestFixture(t)
			if enabled {
				p := f.p
				p.Workspace = filepath.Join(f.p.Workspace, "qualification")
				p.PersistentNetworkMode = "restricted_ipv4_egress"
				f.qualification = &qualificationLane{profile: p}
			}
			id := strings.Repeat("1", 32)
			entry := fleetTestRoute(t, f, id, id)
			owner := f.managers[id]
			fleetTestTerminal(t, owner, entry, true)
			c := snapshotTestRecord().Command
			c.SourceStartOperationID = id
			c.DiskOwnerOperationID = id
			c.SourceStartCommandSHA256 = entry.CommandSHA256
			c.KernelSHA256 = f.p.Kernel.SHA256
			c.RootFSSHA256 = f.p.RootFS.SHA256
			c.DataDiskSHA256 = f.p.DataDisk.SHA256
			c.InitrdSHA256 = profileInitrdHash(f.p)
			want := profileHash(f.p)
			wrong := []string{profileHash(owner.p)}
			if enabled {
				want = profileHash(f.qualification.profile)
				wrong = append(wrong, profileHash(f.p))
			}
			var stages []string
			defer log.SetOutput(log.Writer())
			defer log.SetFlags(log.Flags())
			defer slog.SetDefault(slog.Default())
			slog.SetDefault(slog.New(snapshotStageHandler{slog.NewTextHandler(io.Discard, nil), func(r slog.Record) {
				if !f.mu.TryLock() {
					t.Fatal("snapshot event under fleet lock")
				}
				defer f.mu.Unlock()
				if !owner.mu.TryLock() {
					t.Fatal("snapshot event under manager lock")
				}
				defer owner.mu.Unlock()
				r.Attrs(func(a slog.Attr) bool {
					if r.NumAttrs() != 1 || a.Key != "stage" {
						t.Fatal("unexpected capture diagnostic fields")
					}
					stages = append(stages, a.Value.String())
					return true
				})
			}}))
			checkStage := func(want string) {
				t.Helper()
				if len(stages) != 1 || stages[0] != want {
					t.Fatalf("want one %s event, got %v", want, stages)
				}
				stages = nil
			}
			for _, hash := range wrong {
				if hash == want {
					t.Fatal("fixture profiles must differ")
				}
				c.QualifiedProfileSHA256 = hash
				if _, e := f.Snapshot(context.Background(), c); !errors.Is(e, ErrProfileConflict) {
					t.Fatal("non-qualified profile accepted", e)
				}
				checkStage("source_profile")
			}
			c.QualifiedProfileSHA256 = want
			// Correct qualification must pass the profile gate. The intentionally
			// proofless terminal owner is then refused by the shutdown safety gate.
			if _, e := f.Snapshot(context.Background(), c); !errors.Is(e, ErrRecoveryRequired) {
				t.Fatal("qualified profile did not reach shutdown validation", e)
			}
			checkStage("stopped_source")
			c.Action = "delete"
			c.SnapshotManifestSHA256 = strings.Repeat("a", 64)
			if _, e := f.Snapshot(context.Background(), c); !errors.Is(e, ErrProfileConflict) || len(stages) != 0 {
				t.Fatal("failed deletion reported as a capture", e)
			}
		})
	}
}
