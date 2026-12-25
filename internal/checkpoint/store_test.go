package checkpoint

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type zeros struct{}

func (zeros) Read(b []byte) (int, error) { clear(b); return len(b), nil }

var memoryDigest string
var memoryDigestOnce sync.Once

func artifactDigest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func storeFixture(t *testing.T) (*Store, string, Manifest, Sources) {
	t.Helper()
	parent := os.Getenv("SHAPEBOX_CHECKPOINT_TEST_PARENT")
	if parent != "" {
		checked, err := Open(parent, testOwner())
		if err != nil {
			t.Fatalf("unsafe checkpoint test parent: %v", err)
		}
		if err = checked.Close(); err != nil {
			t.Fatal(err)
		}
	} else {
		var err error
		parent, err = os.UserHomeDir()
		if err != nil {
			t.Fatal(err)
		}
	}
	root, e := os.MkdirTemp(parent, ".checkpoint-test-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	s, e := Open(root, testOwner())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { s.Close() })
	m := fixtureManifest()
	m.Resources.MemoryMiB = 128
	m.Source.RuntimeProfileSHA256 = m.Resources.SHA256()
	b := bytes.Repeat([]byte("x"), 4096)
	memoryDigestOnce.Do(func() {
		h := sha256.New()
		io.CopyBuffer(h, io.LimitReader(zeros{}, 128<<20), make([]byte, 64<<10))
		memoryDigest = hex.EncodeToString(h.Sum(nil))
	})
	a := Artifact{int64(len(b)), artifactDigest(b)}
	m.Artifacts = Artifacts{a, a, Artifact{128 << 20, memoryDigest}, a}
	return s, root, m, Sources{bytes.NewReader(b), bytes.NewReader(b), io.LimitReader(zeros{}, 128<<20), bytes.NewReader(b)}
}

type forbiddenReader struct{ t *testing.T }

func (r forbiddenReader) Read([]byte) (int, error) {
	r.t.Error("replay consumed source")
	return 0, errors.New("must not read")
}
func TestStorePublishVerifyExactReplayAndMutation(t *testing.T) {
	s, root, m, src := storeFixture(t)
	if _, e := s.Publish(context.Background(), m, src); e != nil {
		t.Fatal(e)
	}
	if got, e := s.Verify(context.Background(), m.CheckpointID, m.SHA256()); e != nil || got != m {
		t.Fatal("verification", e)
	}
	blocked := forbiddenReader{t}
	if _, e := s.Publish(context.Background(), m, Sources{blocked, blocked, blocked, blocked}); e != nil {
		t.Fatal("exact replay", e)
	}
	changed := m
	changed.CreatedAt = changed.CreatedAt.Add(time.Second)
	if _, e := s.Publish(context.Background(), changed, Sources{blocked, blocked, blocked, blocked}); e == nil {
		t.Fatal("conflicting manifest accepted")
	}
	file := filepath.Join(root, m.CheckpointID, RootFileName)
	if e := os.WriteFile(file, []byte("changed"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Verify(context.Background(), m.CheckpointID, m.SHA256()); e == nil {
		t.Fatal("mutated artifact accepted")
	}
}
func TestStoreFailureCleanupAndUncertainStaging(t *testing.T) {
	s, root, m, src := storeFixture(t)
	src.Root = bytes.NewReader([]byte("wrong"))
	if _, e := s.Publish(context.Background(), m, src); e == nil {
		t.Fatal("bad source accepted")
	}
	names, e := os.ReadDir(root)
	if e != nil || len(names) != 0 {
		t.Fatal("owned staging leaked", e)
	}
	partial := filepath.Join(root, ".checkpoint-stage-"+strings.Repeat("f", 32))
	if e = os.Mkdir(partial, 0700); e != nil {
		t.Fatal(e)
	}
	blocked := forbiddenReader{t}
	if _, e = s.Publish(context.Background(), m, Sources{blocked, blocked, blocked, blocked}); e == nil {
		t.Fatal("uncertain staging ignored")
	}
	if _, e = os.Stat(partial); e != nil {
		t.Fatal("foreign staging removed")
	}
}
func TestStorePartialCollisionAndUnsafePaths(t *testing.T) {
	s, root, m, _ := storeFixture(t)
	blocked := forbiddenReader{t}
	outside := filepath.Join(root, "outside")
	if e := os.Mkdir(outside, 0700); e != nil {
		t.Fatal(e)
	}
	dest := filepath.Join(root, m.CheckpointID)
	if e := os.Symlink(outside, dest); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Publish(context.Background(), m, Sources{blocked, blocked, blocked, blocked}); e == nil {
		t.Fatal("symlink adopted")
	}
	if _, e := s.Verify(context.Background(), "../outside", m.SHA256()); e == nil {
		t.Fatal("traversal")
	}
	if e := os.Remove(dest); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(dest, 0700); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Publish(context.Background(), m, Sources{blocked, blocked, blocked, blocked}); e == nil {
		t.Fatal("partial repaired")
	}
	if e := os.Chmod(root, 0755); e != nil {
		t.Fatal(e)
	}
	if _, e := Open(root, testOwner()); e == nil {
		t.Fatal("public root accepted")
	}
}
func TestStoreCrossHandleLockCancellation(t *testing.T) {
	s, root, _, _ := storeFixture(t)
	second, e := Open(root, testOwner())
	if e != nil {
		t.Fatal(e)
	}
	defer second.Close()
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- s.withLocked(context.Background(), func(int) error { close(entered); <-release; return nil })
	}()
	<-entered
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e = second.withLocked(ctx, func(int) error { t.Fatal("canceled waiter entered"); return nil }); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	close(release)
	if e = <-done; e != nil {
		t.Fatal(e)
	}
	if e = second.withLocked(context.Background(), func(int) error { return nil }); e != nil {
		t.Fatal(e)
	}
}
func TestStoreRejectsExtraAndHardlinkedArtifacts(t *testing.T) {
	s, root, m, src := storeFixture(t)
	if _, e := s.Publish(context.Background(), m, src); e != nil {
		t.Fatal(e)
	}
	dir := filepath.Join(root, m.CheckpointID)
	extra := filepath.Join(dir, "extra")
	if e := os.WriteFile(extra, []byte("x"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Verify(context.Background(), m.CheckpointID, m.SHA256()); e == nil {
		t.Fatal("extra file accepted")
	}
	if e := os.Remove(extra); e != nil {
		t.Fatal(e)
	}
	if e := os.Link(filepath.Join(dir, StateFileName), filepath.Join(root, "foreign-link")); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Verify(context.Background(), m.CheckpointID, m.SHA256()); e == nil {
		t.Fatal("hardlink accepted")
	}
}

type cancelReader struct {
	err    error
	cancel context.CancelFunc
	done   bool
}

func (r *cancelReader) Read(b []byte) (int, error) {
	if r.done {
		return 0, io.EOF
	}
	r.done = true
	n := copy(b, bytes.Repeat([]byte("x"), 4096))
	r.cancel()
	return n, r.err
}

func TestStoreCancellationDuringCopyRemovesOwnedStaging(t *testing.T) {
	for _, tc := range []struct {
		name string
		read error
		want error
	}{
		{"data", nil, context.Canceled},
		{"data and EOF", io.EOF, context.Canceled},
		{"data and failure", io.ErrUnexpectedEOF, io.ErrUnexpectedEOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, root, m, src := storeFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			src.Root = &cancelReader{cancel: cancel, err: tc.read}
			src.Data = forbiddenReader{t}
			durableHook = func(op durableOp) error {
				if !op.Done && ctx.Err() != nil {
					t.Errorf("unexpected %s after canceled read: %s", op.Kind, op.Label)
				}
				return nil
			}
			defer func() { durableHook = nil }()
			if _, err := s.Publish(ctx, m, src); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			assertCanceledStageRemoved(t, root)
		})
	}
}

func TestStoreCancellationAtArtifactSync(t *testing.T) {
	for _, name := range []string{RootFileName, StateFileName} {
		t.Run(name, func(t *testing.T) {
			s, root, m, src := storeFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if name == RootFileName {
				// Cancellation must precede even validation of the next source.
				src.Data = nil
			}
			durableHook = func(op durableOp) error {
				if !op.Done && ctx.Err() != nil {
					t.Errorf("unexpected %s after canceled sync: %s", op.Kind, op.Label)
				}
				if op.Done && op.Kind == "fsync" && op.Label == "publish-artifact:"+name && op.Err == nil {
					cancel()
				}
				return nil
			}
			defer func() { durableHook = nil }()
			if _, err := s.Publish(ctx, m, src); !errors.Is(err, context.Canceled) {
				t.Fatal("cancellation at artifact sync", err)
			}
			assertCanceledStageRemoved(t, root)
		})
	}
}

func assertCanceledStageRemoved(t *testing.T, root string) {
	t.Helper()
	names, err := os.ReadDir(root)
	if err != nil || len(names) != 0 {
		t.Fatal("canceled publication left store entries", names, err)
	}
}

func TestStoreFixtureExplicitParentWithoutHome(t *testing.T) {
	_, parent, _, _ := storeFixture(t)
	t.Setenv("SHAPEBOX_CHECKPOINT_TEST_PARENT", parent)
	t.Setenv("HOME", "")
	_, child, _, _ := storeFixture(t)
	if filepath.Dir(child) != parent {
		t.Fatal("explicit qualification parent was not used")
	}
}
