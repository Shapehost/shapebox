//go:build linux

package guestfilestream

import (
	"bytes"
	"context"
	"errors"
	"github.com/ccycv/agents-cloud/internal/guestfile"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func engineCommand(id string, data []byte) Command {
	now := time.Now().UTC()
	return Command{Version: Version, Runtime: Runtime{GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: strings.Repeat("a", 32), ProjectID: strings.Repeat("a", 32), MachineID: strings.Repeat("b", 32), AssignmentID: strings.Repeat("c", 32), StartOperationID: strings.Repeat("d", 32), StartCommandSHA256: strings.Repeat("e", 64), NodeID: "node-1", NodeGenerationSHA256: strings.Repeat("f", 64), MachineGeneration: 1, AssignmentEpoch: 1}, TransferID: strings.Repeat(id, 32), Action: ActionPut, Name: "large.bin", Size: int64(len(data)), ContentSHA256: guestfile.ContentHash(data), IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
}
func engineFixture(t *testing.T) (*Engine, string) {
	t.Helper()
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	c := engineCommand("1", nil)
	e, err := NewEngine(root, func(context.Context) (string, string, error) { return c.GuestBootID, c.AgentEpoch, nil })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := e.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	return e, root
}
func preparedPut(t *testing.T, e *Engine, c Command, data []byte) Descriptor {
	t.Helper()
	d, err := e.Prepare(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.Write(context.Background(), c, io.NopCloser(bytes.NewReader(data)))
	if err != nil || got != d {
		t.Fatal("stage failed", err)
	}
	return d
}
func TestEnginePutNeedsExplicitCommitAndPreservesCreateOnly(t *testing.T) {
	e, root := engineFixture(t)
	data := bytes.Repeat([]byte("abc"), 100000)
	c := engineCommand("1", data)
	d := preparedPut(t, e, c, data)
	target := filepath.Join(root, "workspace", c.Name)
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatal("published before Commit")
	}
	r, err := e.Commit(context.Background(), c, d)
	if err != nil || !r.ValidFor(c) {
		t.Fatal(err)
	}
	replay, err := e.Commit(context.Background(), c, d)
	if err != nil || replay != r {
		t.Fatal("commit replay", err)
	}
	got, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal("published content changed")
	}
	if _, err = e.Release(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	next := engineCommand("2", []byte("different"))
	nd := preparedPut(t, e, next, []byte("different"))
	if _, err = e.Commit(context.Background(), next, nd); err == nil {
		t.Fatal("existing target overwritten")
	}
	got, _ = os.ReadFile(target)
	if !bytes.Equal(got, data) {
		t.Fatal("create-only violated")
	}
	if _, err = e.Release(context.Background(), next); err == nil {
		t.Fatal("ambiguous commit discarded")
	}
}

type bufferCloser struct{ bytes.Buffer }

func (b *bufferCloser) Close() error { return nil }
func TestEngineGetRetainsImmutableSpoolAndAggregateHold(t *testing.T) {
	e, root := engineFixture(t)
	c := engineCommand("1", []byte("old"))
	d := preparedPut(t, e, c, []byte("old"))
	if _, err := e.Commit(context.Background(), c, d); err != nil {
		t.Fatal(err)
	}
	get := engineCommand("2", nil)
	get.Action = ActionGet
	get.Size = 0
	get.ContentSHA256 = ""
	get.MaxBytes = MaxFileBytes
	gd, err := e.Prepare(context.Background(), get)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(root, "workspace", get.Name), []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	out := &bufferCloser{}
	if _, err = e.Read(context.Background(), get, gd, out); err != nil || out.String() != "old" {
		t.Fatal("spool reread source", err)
	}
	next := engineCommand("3", []byte("next"))
	if _, err = e.Prepare(context.Background(), next); !errors.Is(err, ErrCapacity) {
		t.Fatal("aggregate spool hold lost", err)
	}
	if err = e.Sweep(context.Background(), get.ExpiresAt.Add(Retention)); err != nil {
		t.Fatal(err)
	}
	if _, err = e.Prepare(context.Background(), next); err != nil {
		t.Fatal(err)
	}
}
func TestEngineRejectsTruncatedExcessAndWrongHash(t *testing.T) {
	for _, data := range [][]byte{[]byte("a"), []byte("abcd"), []byte("xyz")} {
		t.Run(string(data), func(t *testing.T) {
			e, root := engineFixture(t)
			c := engineCommand("1", []byte("abc"))
			if _, err := e.Prepare(context.Background(), c); err != nil {
				t.Fatal(err)
			}
			if _, err := e.Write(context.Background(), c, io.NopCloser(bytes.NewReader(data))); err == nil {
				t.Fatal("invalid bytes accepted")
			}
			if _, err := os.Stat(filepath.Join(root, "workspace", c.Name)); !os.IsNotExist(err) {
				t.Fatal("invalid bytes published")
			}
			if _, err := e.Release(context.Background(), c); err != nil {
				t.Fatal("owned failed stage not releasable", err)
			}
		})
	}
}
func TestEngineDeadlineClosesBlockedOwnedReadAndJoins(t *testing.T) {
	e, _ := engineFixture(t)
	c := engineCommand("1", []byte("abc"))
	c.ExpiresAt = time.Now().UTC().Add(80 * time.Millisecond)
	if _, err := e.Prepare(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	reader, writer := io.Pipe()
	defer writer.Close()
	done := make(chan error, 1)
	go func() { _, err := e.Write(context.Background(), c, reader); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expired blocked read accepted")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("owned read not interrupted")
	}
	if _, err := e.Release(context.Background(), c); err != nil {
		t.Fatal("operation slot not joined/released", err)
	}
}
func TestEngineLostCommitReceiptAndInodeReplacementFailClosed(t *testing.T) {
	for _, change := range []string{"lost_receipt", "replace", "orphan_terminal"} {
		t.Run(change, func(t *testing.T) {
			e, root := engineFixture(t)
			c := engineCommand("1", []byte("abc"))
			d := preparedPut(t, e, c, []byte("abc"))
			dir := filepath.Join(root, ".agents-cloud-file-stream", c.TransferID)
			switch change {
			case "lost_receipt":
				if _, err := e.Commit(context.Background(), c, d); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(filepath.Join(dir, "committed.json")); err != nil {
					t.Fatal(err)
				}
				if _, err := e.Commit(context.Background(), c, d); err == nil {
					t.Fatal("ambiguous commit republished")
				}
			case "replace":
				if err := os.Rename(filepath.Join(dir, "payload"), filepath.Join(root, "old")); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "payload"), []byte("abc"), 0600); err != nil {
					t.Fatal(err)
				}
				if _, err := e.Commit(context.Background(), c, d); err == nil {
					t.Fatal("replaced inode published")
				}
			case "orphan_terminal":
				if _, err := e.Commit(context.Background(), c, d); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(filepath.Join(dir, "commit.json")); err != nil {
					t.Fatal(err)
				}
				if _, err := e.Lookup(context.Background(), c); err == nil {
					t.Fatal("orphan terminal accepted")
				}
			}
			if _, err := e.Release(context.Background(), c); err == nil {
				t.Fatal("uncertain ownership released")
			}
		})
	}
}
func TestEngineEpochDriftRejectsFreshButAllowsRelease(t *testing.T) {
	e, _ := engineFixture(t)
	c := engineCommand("1", []byte("abc"))
	d := preparedPut(t, e, c, []byte("abc"))
	e.epochs = func(context.Context) (string, string, error) { return c.GuestBootID, strings.Repeat("b", 32), nil }
	if _, err := e.Commit(context.Background(), c, d); !errors.Is(err, ErrConflict) {
		t.Fatal("epoch drift accepted", err)
	}
	if _, err := e.Release(context.Background(), c); err != nil {
		t.Fatal("historical release depends on current epoch", err)
	}
}

func TestEngineDeadlineClosesBlockedOwnedWriterAndJoins(t *testing.T) {
	e, root := engineFixture(t)
	c := engineCommand("1", []byte("abc"))
	d := preparedPut(t, e, c, []byte("abc"))
	if _, err := e.Commit(context.Background(), c, d); err != nil {
		t.Fatal(err)
	}
	get := engineCommand("2", nil)
	get.Action = ActionGet
	get.Size = 0
	get.ContentSHA256 = ""
	get.MaxBytes = MaxFileBytes
	get.ExpiresAt = time.Now().UTC().Add(100 * time.Millisecond)
	gd, err := e.Prepare(context.Background(), get)
	if err != nil {
		t.Fatal(err)
	}
	reader, writer := io.Pipe()
	defer reader.Close()
	done := make(chan error, 1)
	go func() { _, err := e.Read(context.Background(), get, gd, writer); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expired blocked writer accepted")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("owned writer not interrupted")
	}
	if _, err := e.Release(context.Background(), get); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "workspace", get.Name)); err != nil {
		t.Fatal("release removed original source", err)
	}
}

func TestEngineGuestPathsRejectSymlinkSpecialAndHardlink(t *testing.T) {
	for _, kind := range []string{"symlink", "fifo", "hardlink"} {
		t.Run(kind, func(t *testing.T) {
			e, root := engineFixture(t)
			workspace := filepath.Join(root, "workspace")
			if err := os.Mkdir(workspace, 0755); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(workspace, "file.bin")
			source := filepath.Join(root, "outside")
			if err := os.WriteFile(source, []byte("private"), 0600); err != nil {
				t.Fatal(err)
			}
			var err error
			switch kind {
			case "symlink":
				err = os.Symlink(source, target)
			case "fifo":
				err = unix.Mkfifo(target, 0600)
			case "hardlink":
				err = os.Link(source, target)
			}
			if err != nil {
				t.Fatal(err)
			}
			c := engineCommand("1", nil)
			c.Action = ActionGet
			c.ContentSHA256 = ""
			c.MaxBytes = MaxFileBytes
			c.Name = "file.bin"
			if _, err = e.Prepare(context.Background(), c); err == nil {
				t.Fatal("unsafe guest source accepted")
			}
			got, err := os.ReadFile(source)
			if err != nil || string(got) != "private" {
				t.Fatal("foreign source changed")
			}
		})
	}
}
func TestEngineSweepRejectsSwappedJournalAndRetainsUnexpiredSpool(t *testing.T) {
	e, root := engineFixture(t)
	c := engineCommand("1", []byte("abc"))
	preparedPut(t, e, c, []byte("abc"))
	if err := e.Sweep(context.Background(), c.ExpiresAt.Add(Retention-time.Nanosecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Prepare(context.Background(), engineCommand("2", nil)); !errors.Is(err, ErrCapacity) {
		t.Fatal("unexpired stage hold lost", err)
	}
	journal := filepath.Join(root, ".agents-cloud-file-stream")
	saved := filepath.Join(root, "saved")
	if err := os.Rename(journal, saved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(saved, journal); err != nil {
		t.Fatal(err)
	}
	if err := e.Sweep(context.Background(), c.ExpiresAt.Add(Retention)); err == nil {
		t.Fatal("swapped journal followed")
	}
	if _, err := os.Stat(filepath.Join(saved, c.TransferID, "payload")); err != nil {
		t.Fatal("symlink sweep removed retained payload", err)
	}
}
func TestEngineCommitRechecksEpochAfterFullStageVerification(t *testing.T) {
	e, root := engineFixture(t)
	c := engineCommand("1", []byte("abc"))
	d := preparedPut(t, e, c, []byte("abc"))
	calls := 0
	e.epochs = func(context.Context) (string, string, error) {
		calls++
		if calls == 1 {
			return c.GuestBootID, c.AgentEpoch, nil
		}
		return c.GuestBootID, strings.Repeat("f", 32), nil
	}
	if _, err := e.Commit(context.Background(), c, d); !errors.Is(err, ErrConflict) {
		t.Fatal("late epoch drift accepted", err)
	}
	if calls != 2 {
		t.Fatal("missing late epoch check")
	}
	if _, err := os.Stat(filepath.Join(root, "workspace", c.Name)); !os.IsNotExist(err) {
		t.Fatal("late epoch published target")
	}
	if _, err := e.Release(context.Background(), c); err != nil {
		t.Fatal("prepublication failed stage cannot release", err)
	}
}
