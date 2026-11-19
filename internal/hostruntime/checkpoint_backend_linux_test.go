//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"github.com/ccycv/agents-cloud/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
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
	_, e := startCheckpointPersistentSession(context.Background(), Profile{}, "", "", checkpoint.Manifest{}, "/not-a-checkpoint", CurrentCheckpointCompatibility)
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
	if q.MemoryPath != "/checkpoint-memory.bin" || q.StatePath != "/checkpoint-state.bin" || q.VsockPath != "/vsock.sock" || q.ClockRealtime {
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

func TestCheckpointBinaryVersionSeparatesBoundedDiagnosticStream(t *testing.T) {
	home := os.Getenv("AGENTS_CHECKPOINT_TEST_PARENT")
	var e error
	if home == "" {
		home, e = os.UserHomeDir()
	}
	if e != nil {
		t.Fatal(e)
	}
	dir, e := os.MkdirTemp(home, ".checkpoint-version-test-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	for _, tc := range []struct {
		name, stdout, stderr string
		pass                 bool
	}{
		{"normal-firecracker", "Firecracker v1.16.0", "[anonymous-instance:main] Firecracker exiting successfully. exit_code=0", true},
		{"actual-firecracker-stdout", "Firecracker v1.16.0\n\n2026-11-14T19:51:40.143619702 [anonymous-instance:main] Firecracker exiting successfully. exit_code=0", "", true},
		{"unexpected-stdout-tail", "Firecracker v1.16.0\nunrecognized diagnostic", "", false},
		{"failed-exit-tail", "Firecracker v1.16.0\n2026-11-14T19:51:40.143619702 [anonymous-instance:main] Firecracker exiting successfully. exit_code=1", "", false},
		{"stderr-is-not-version", "unexpected", "Firecracker v1.16.0", false},
		{"stdout-overflow", strings.Repeat("x", 1025), "", false},
		{"stderr-overflow", "Firecracker v1.16.0", strings.Repeat("x", 1025), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			script := []byte("#!/bin/sh\nprintf '%s\\n' '" + tc.stdout + "'\nprintf '%s\\n' '" + tc.stderr + "' >&2\n")
			path := filepath.Join(dir, tc.name)
			if e := os.WriteFile(path, script, 0700); e != nil {
				t.Fatal(e)
			}
			h := sha256.Sum256(script)
			got, e := checkpointBinaryVersion(context.Background(), Artifact{Path: path, SHA256: hex.EncodeToString(h[:])}, "Firecracker")
			if tc.pass {
				if e != nil || got != "Firecracker v1.16.0" {
					t.Fatalf("normal diagnostics rejected: %q %v", got, e)
				}
			} else if e == nil {
				t.Fatal("invalid/oversized output accepted")
			}
		})
	}
}

func TestCheckpointVersionBufferDoesNotExposeBypass(t *testing.T) {
	var output checkpointVersionBuffer
	if _, ok := any(&output).(io.ReaderFrom); ok {
		t.Fatal("ReaderFrom bypasses bounded Write")
	}
	n, e := io.Copy(&output, strings.NewReader(strings.Repeat("x", 1025)))
	if e == nil || n != 0 || output.String() != "" {
		t.Fatalf("unbounded copy accepted: %d %v", n, e)
	}
}

func TestCheckpointVersionDiagnosticIsFirecrackerOnly(t *testing.T) {
	tail := "\n2026-11-14T19:51:40.143619702 [anonymous-instance:main] Firecracker exiting successfully. exit_code=0"
	for _, raw := range []string{"Jailer v1.16.0" + tail, "Firecracker v1.15.0" + tail, "Firecracker v1.16.0" + tail + tail} {
		name := "Firecracker"
		if strings.HasPrefix(raw, "Jailer") {
			name = "Jailer"
		}
		if _, e := checkpointVersionOutput(name, raw); e == nil {
			t.Fatal("unexpected version or diagnostic accepted")
		}
	}
	if v, e := checkpointVersionOutput("Jailer", "\nJailer v1.16.0\n"); e != nil || v != "Jailer v1.16.0" {
		t.Fatal(v, e)
	}
}
