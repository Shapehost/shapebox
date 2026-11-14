//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"github.com/ccycv/agents-cloud/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestCheckpointSnapshotOutputPinsOnlyOwnedRegularInode(t *testing.T) {
	for _, kind := range []string{"valid", "symlink", "hardlink", "too_large", "writable", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "memory.bin")
			if kind == "fifo" {
				if e := unix.Mkfifo(path, 0600); e != nil {
					t.Fatal(e)
				}
			} else {
				if e := os.WriteFile(path, []byte("snapshot"), 0644); e != nil {
					t.Fatal(e)
				}
			}
			switch kind {
			case "symlink":
				if e := os.Rename(path, path+"-target"); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(path+"-target", path); e != nil {
					t.Fatal(e)
				}
			case "hardlink":
				if e := os.Link(path, path+"-alias"); e != nil {
					t.Fatal(e)
				}
			case "writable":
				if e := os.Chmod(path, 0666); e != nil {
					t.Fatal(e)
				}
			}
			fd, e := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if e != nil {
				t.Fatal(e)
			}
			defer unix.Close(fd)
			limit := int64(64)
			if kind == "too_large" {
				limit = 1
			}
			f, seal, e := openCheckpointOutput(fd, "memory.bin", uint32(os.Geteuid()), uint32(os.Getegid()), limit)
			if kind != "valid" {
				if e == nil {
					f.Close()
					t.Fatal("unsafe snapshot output accepted")
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			defer f.Close()
			info, e := f.Stat()
			if e != nil || info.Mode().Perm() != 0600 || seal.Bytes != 8 || seal.Inode == 0 {
				t.Fatalf("invalid pinned output: %v", e)
			}
			if e = os.Rename(path, path+"-replaced"); e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(path, []byte("replacement"), 0600); e != nil {
				t.Fatal(e)
			}
			data := make([]byte, 8)
			if _, e = f.ReadAt(data, 0); e != nil || string(data) != "snapshot" {
				t.Fatal("descriptor followed replacement", e)
			}
		})
	}
}
func TestCheckpointRestoreRejectsInvalidBindingBeforeFilesystem(t *testing.T) {
	_, e := startCheckpointPersistentSession(context.Background(), Profile{}, "", "", checkpoint.Manifest{}, "/not-a-checkpoint")
	if e != ErrInvalid {
		t.Fatalf("invalid restore reached filesystem: %v", e)
	}
}
func TestCheckpointContextReaderCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := checkpointContextReader{ctx: ctx, r: readerMustNotRun{t}}
	if _, e := r.Read(make([]byte, 1)); e != context.Canceled {
		t.Fatal(e)
	}
}

type readerMustNotRun struct{ t *testing.T }

func (r readerMustNotRun) Read([]byte) (int, error) {
	r.t.Fatal("canceled copy read source")
	return 0, nil
}

type checkpointLoaderFake struct {
	calls *[]string
	fail  bool
}

func (f checkpointLoaderFake) LoadSnapshot(_ context.Context, q firecracker.LoadSnapshot) error {
	*f.calls = append(*f.calls, "load")
	if q.MemoryPath != "/checkpoint-memory.bin" || q.StatePath != "/checkpoint-state.bin" || q.VsockPath != "/vsock.sock" || !q.ClockRealtime {
		return ErrInvalid
	}
	if f.fail {
		return ErrRecoveryRequired
	}
	return nil
}
func (f checkpointLoaderFake) Resume(context.Context) error {
	*f.calls = append(*f.calls, "resume")
	return nil
}
func TestCheckpointLoadRequiresPausedOwnershipBeforeResume(t *testing.T) {
	for _, failure := range []string{"none", "load", "ownership", "cancel"} {
		t.Run(failure, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var calls []string
			e := loadCheckpointPaused(ctx, checkpointLoaderFake{&calls, failure == "load"}, func(context.Context) error {
				calls = append(calls, "verify-paused")
				if failure == "ownership" {
					return ErrRecoveryRequired
				}
				if failure == "cancel" {
					cancel()
				}
				return nil
			})
			want := []string{"load", "verify-paused"}
			if failure == "load" {
				want = []string{"load"}
			}
			if failure == "none" {
				want = append(want, "resume")
			}
			if !reflect.DeepEqual(calls, want) {
				t.Fatalf("unsafe transition %v", calls)
			}
			if failure == "none" && e != nil || failure != "none" && e == nil {
				t.Fatalf("unexpected result %v", e)
			}
			if failure == "cancel" && !errors.Is(e, context.Canceled) {
				t.Fatal(e)
			}
		})
	}
}
