package checkpointpublication

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
)

// This test-only layout contains six files. The ordinary store still has
// no imported-checkpoint reader, ownership transition or launch path.
const importPublishCrashEnv = "SHAPEBOX_IMPORT_PUBLISH_TEST_CHILD"

func publishImportFixture(parent *os.File, id string, boundary func(string)) error {
	fd := int(parent.Fd())
	boundary("prepared")
	if err := unix.Renameat2(fd, "stage", fd, id, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	boundary("renamed")
	if err := parent.Sync(); err != nil {
		return err
	}
	boundary("synced")
	return nil
}

func crashImportPublisher(t *testing.T, parent *os.File, id, cut string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestImportAtomicPublication$", "-test.count=1")
	cmd.Env = []string{importPublishCrashEnv + "=" + cut + ":" + id, "GOMAXPROCS=2"}
	cmd.ExtraFiles = []*os.File{parent}
	output, err := cmd.CombinedOutput()
	if cmd.ProcessState == nil {
		t.Fatal(err)
	}
	status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
	if !ok || err == nil || !status.Signaled() || status.Signal() != syscall.SIGKILL || ctx.Err() != nil || string(output) != cut+"\n" {
		t.Fatalf("missed %s: %v %q", cut, err, output)
	}
}

func TestImportAtomicPublication(t *testing.T) {
	if value := os.Getenv(importPublishCrashEnv); value != "" {
		cut, id, ok := strings.Cut(value, ":")
		if !ok || !acknowledgementID.MatchString(id) {
			t.Fatal("invalid child input")
		}
		parent := os.NewFile(3, "private fixture parent")
		err := publishImportFixture(parent, id, func(at string) {
			if at == cut {
				fmt.Println(at)
				if err := unix.Kill(os.Getpid(), unix.SIGKILL); err != nil {
					t.Fatal(err)
				}
			}
		})
		t.Fatal("writer survived", err)
	}
	e, b, obs, dcm, local := importFixture(t)
	for _, cut := range []string{"prepared", "renamed", "synced", "collision"} {
		t.Run(cut, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			root := t.TempDir()
			must(os.Chmod(root, 0700))
			parent, err := os.Open(root)
			must(err)
			defer parent.Close()
			must(unix.Flock(int(parent.Fd()), unix.LOCK_EX|unix.LOCK_NB))
			stage, final := filepath.Join(root, "stage"), filepath.Join(root, b.CheckpointID)
			must(os.Mkdir(stage, 0700))
			dir, err := os.Open(stage)
			must(err)
			defer dir.Close()
			identity := func(path string) importFileID {
				var st unix.Stat_t
				must(unix.Lstat(path, &st))
				return importID(st)
			}
			p := importProgress{Version: 1, Binding: b, Directory: identity(stage)}
			names := [4]string{checkpoint.RootFileName, checkpoint.DataFileName, checkpoint.MemoryFileName, checkpoint.StateFileName}
			for i, name := range names {
				path := filepath.Join(stage, name)
				must(os.WriteFile(path, nil, 0600))
				p.Files[i] = identity(path)
			}
			must(dir.Sync())
			raw, err := json.Marshal(p)
			must(err)
			scratch := importScratch{Directory: dir, Progress: raw, ProgressSHA256: sumBytes(raw)}
			commit := func(previous string, next, seal []byte) error {
				if previous != scratch.ProgressSHA256 || scratch.Seal != nil {
					return ErrImportIdentity
				}
				scratch.Progress, scratch.ProgressSHA256, scratch.Seal = next, sumBytes(next), seal
				return nil
			}
			_, files := publicationFixture()
			sources := [4]io.ReaderAt{files.Root, files.Data, files.Memory, files.State}
			must(stageImport(t.Context(), e, b, dcm, local, obs, scratch, sources, func(previous string, next []byte) error { return commit(previous, next, nil) }))
			must(sealImportScratch(t.Context(), e, b, dcm, local, obs, scratch, func(context.Context) (ImportObservation, time.Time, error) {
				return obs, e.Local.CreatedAt.Add(time.Minute), nil
			}, commit))
			for name, data := range map[string][]byte{"manifest.json": local, "import.json": scratch.Seal} {
				file, err := os.OpenFile(filepath.Join(stage, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
				must(err)
				_, err = file.Write(data)
				must(err)
				must(file.Sync())
				must(file.Close())
			}
			must(dir.Sync())
			must(parent.Sync())
			// The parent retains independent pins through the publisher's death.
			// Never accept another directory, even with matching file contents.
			verify := func(path string) error {
				if identity(path) != p.Directory {
					return ErrImportIdentity
				}
				entries, err := os.ReadDir(path)
				if err != nil || len(entries) != 6 {
					return ErrImportIdentity
				}
				manifest, err := os.ReadFile(filepath.Join(path, "manifest.json"))
				if err != nil || !bytes.Equal(manifest, local) {
					return ErrImportIdentity
				}
				record, err := os.ReadFile(filepath.Join(path, "import.json"))
				if err != nil || !bytes.Equal(record, scratch.Seal) {
					return ErrImportIdentity
				}
				ownership := checkpoint.Ownership{Version: importFixtureOwnershipVersion, CheckpointID: b.CheckpointID, ManifestSHA256: b.LocalManifestSHA256, Revision: 1, Phase: "imported"}
				if err := CheckImportedIdentity(e, b, dcm, manifest, record, obs, ownership); err != nil {
					return err
				}
				a := e.Local.Artifacts
				for i, want := range []checkpoint.Artifact{a.Root, a.Data, a.Memory, a.State} {
					file := filepath.Join(path, names[i])
					if identity(file) != p.Files[i] {
						return ErrImportIdentity
					}
					f, err := os.Open(file)
					if err != nil {
						return err
					}
					h := sha256.New()
					n, err := io.Copy(h, io.LimitReader(f, want.Bytes+1))
					if closeErr := f.Close(); err != nil || closeErr != nil || n != want.Bytes || hex.EncodeToString(h.Sum(nil)) != want.SHA256 {
						return ErrImportIdentity
					}
				}
				return nil
			}
			publish := func() error { return publishImportFixture(parent, b.CheckpointID, func(string) {}) }
			absent := func(path string) {
				t.Helper()
				if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Fatalf("expected absent %s: %v", path, err)
				}
			}
			if cut == "collision" {
				// An ordinary replacing rename would silently remove an empty directory.
				must(os.Mkdir(final, 0700))
				occupied := identity(final)
				if err := publish(); !errors.Is(err, unix.EEXIST) || identity(final) != occupied {
					t.Fatal("replaced existing checkpoint", err)
				}
				if !errors.Is(verify(final), ErrImportIdentity) {
					t.Fatal("adopted collision")
				}
				must(verify(stage))
				return
			}
			crashImportPublisher(t, parent, b.CheckpointID, cut)
			if cut == "prepared" {
				absent(final)
				must(verify(stage))
				must(publish())
			}
			absent(stage)
			must(verify(final))
			// Reconcile a lost acknowledgement by verifying, then repeating only
			// the parent sync. Never rename over a visible checkpoint.
			must(parent.Sync())
			if cut == "synced" {
				// A second valid record for this binding at a different time
				// must not replace the independently retained original seal.
				other, err := json.Marshal(importRecord{1, b, e.Local.CreatedAt.Add(2 * time.Minute)})
				must(err)
				if !validImportRecord(other, b) {
					t.Fatal("invalid alternate seal fixture")
				}
				name := filepath.Join(final, "import.json")
				must(os.WriteFile(name, other, 0600))
				if !errors.Is(verify(final), ErrImportIdentity) {
					t.Fatal("accepted altered import record")
				}
				must(os.WriteFile(name, scratch.Seal, 0600))
				must(os.WriteFile(filepath.Join(final, checkpoint.RootFileName), []byte("toor"), 0600))
				if !errors.Is(verify(final), ErrImportIdentity) {
					t.Fatal("accepted altered root on the same inode")
				}
			}
		})
	}
}
