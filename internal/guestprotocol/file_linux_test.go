//go:build linux

package guestprotocol

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestfile"
	"golang.org/x/sys/unix"
)

func fileTestEngine(t *testing.T) (*fileEngine, *time.Time) {
	t.Helper()
	now := time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)
	e := &fileEngine{root: t.TempDir(), now: func() time.Time { return now }}
	return e, &now
}
func fileTestCommand(now time.Time, id, action, name string, data []byte) guestfile.Command {
	c := guestfile.Command{Version: 1, FileID: strings.Repeat(id, 32), ProjectID: strings.Repeat("1", 32), MachineID: strings.Repeat("2", 32), AssignmentID: strings.Repeat("3", 32), StartOperationID: strings.Repeat("4", 32), StartCommandSHA256: strings.Repeat("5", 64), NodeID: "lab", NodeGenerationSHA256: strings.Repeat("6", 64), MachineGeneration: 1, AssignmentEpoch: 1, Action: action, Name: name, TimeoutMS: 1000, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	if action == guestfile.ActionPut {
		c.Data = data
		c.Size = len(data)
		c.ContentSHA256 = guestfile.ContentHash(data)
	}
	return c
}
func fileCheck(t *testing.T, c guestfile.Command, r guestfile.Result, status, code string) {
	t.Helper()
	if err := r.ValidateFor(c); err != nil {
		t.Fatalf("invalid result: %+v: %v", r, err)
	}
	if r.Status != status || r.ErrorCode != code {
		t.Fatalf("result = %+v; want %s/%s", r, status, code)
	}
}

func TestGuestFileCreateReadReplayAndExpiry(t *testing.T) {
	e, now := fileTestEngine(t)
	ctx := context.Background()
	data := []byte{0, 1, 2, 255, '\n'}
	put := fileTestCommand(*now, "a", "put", "artifact.bin", data)
	r := e.handle(ctx, put)
	fileCheck(t, put, r, "completed", "")
	if len(r.Data) != 0 {
		t.Fatal("put leaked bytes in receipt")
	}
	get := fileTestCommand(*now, "b", "get", "artifact.bin", nil)
	got := e.handle(ctx, get)
	fileCheck(t, get, got, "completed", "")
	if !bytes.Equal(got.Data, data) {
		t.Fatal("read bytes changed")
	}
	if err := os.WriteFile(filepath.Join(e.root, "workspace", "artifact.bin"), []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	replay := e.handle(ctx, get)
	if !bytes.Equal(replay.Data, data) || !replay.CompletedAt.Equal(got.CompletedAt) {
		t.Fatal("get replay reread file")
	}
	// Original put is replayed without overwriting the independently changed file.
	fileCheck(t, put, e.handle(ctx, put), "completed", "")
	live, _ := os.ReadFile(filepath.Join(e.root, "workspace", "artifact.bin"))
	if string(live) != "changed" {
		t.Fatal("put replay mutated destination")
	}
	conflict := put
	conflict.Data = []byte("different")
	conflict.Size = len(conflict.Data)
	conflict.ContentSHA256 = guestfile.ContentHash(conflict.Data)
	fileCheck(t, conflict, e.handle(ctx, conflict), "rejected", "conflict")
	if err := os.WriteFile(filepath.Join(e.root, ".agents-cloud-file", get.FileID+".pending"), []byte("interrupted cache update"), 0600); err != nil {
		t.Fatal(err)
	}
	*now = get.PayloadExpiresAt()
	fileCheck(t, get, e.handle(ctx, get), "rejected", "result_expired")
	raw, err := os.ReadFile(filepath.Join(e.root, ".agents-cloud-file", get.FileID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(`"data"`)) || !bytes.Contains(raw, []byte("result_expired")) {
		t.Fatal("expired payload retained")
	}
	fileCheck(t, put, e.handle(ctx, put), "rejected", "result_expired")
}

func TestGuestFileCrashBoundariesNeverRepeatMutation(t *testing.T) {
	for _, point := range []string{"after_intent", "after_rename", "before_result", "after_result"} {
		t.Run(point, func(t *testing.T) {
			e, now := fileTestEngine(t)
			c := fileTestCommand(*now, "a", "put", "target", []byte("original"))
			e.fault = func(at string) error {
				if at == point {
					return errors.New("simulated process loss")
				}
				return nil
			}
			first := e.handle(context.Background(), c)
			if first.Status != "unknown" {
				t.Fatalf("expected ambiguity: %+v", first)
			}
			if first.ValidateFor(c) != nil {
				t.Fatal("unknown included invalid completed payload")
			}
			destination := filepath.Join(e.root, "workspace", "target")
			if point == "after_intent" {
				if _, err := os.Stat(destination); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("published before durable intent")
				}
			}
			if err := os.WriteFile(destination, []byte("external replacement"), 0600); err != nil {
				t.Fatal(err)
			}
			// A new engine models process restart and loss of every in-memory cache.
			restarted := &fileEngine{root: e.root, now: e.now}
			again := restarted.handle(context.Background(), c)
			if point == "after_result" {
				fileCheck(t, c, again, "completed", "")
			} else {
				fileCheck(t, c, again, "unknown", "intent_without_result")
			}
			data, _ := os.ReadFile(destination)
			if string(data) != "external replacement" {
				t.Fatal("ambiguous replay overwrote file")
			}
		})
	}
}

func TestGuestFileNoSpaceAndCreateOnly(t *testing.T) {
	for _, point := range []string{"put_write", "put_fsync", "before_rename"} {
		t.Run(point, func(t *testing.T) {
			e, now := fileTestEngine(t)
			c := fileTestCommand(*now, "a", "put", "target", []byte("payload"))
			e.fault = func(at string) error {
				if at == point {
					return unix.ENOSPC
				}
				return nil
			}
			fileCheck(t, c, e.handle(context.Background(), c), "rejected", "no_space")
			e.fault = nil
			fileCheck(t, c, e.handle(context.Background(), c), "rejected", "no_space")
			entries, err := os.ReadDir(filepath.Join(e.root, "workspace"))
			if err != nil || len(entries) != 0 {
				t.Fatalf("failed put left payload: %v %v", entries, err)
			}
		})
	}
	e, now := fileTestEngine(t)
	ctx := context.Background()
	first := fileTestCommand(*now, "a", "put", "target", []byte("one"))
	fileCheck(t, first, e.handle(ctx, first), "completed", "")
	second := fileTestCommand(*now, "b", "put", "target", []byte("two"))
	fileCheck(t, second, e.handle(ctx, second), "rejected", "already_exists")
	data, _ := os.ReadFile(filepath.Join(e.root, "workspace", "target"))
	if string(data) != "one" {
		t.Fatal("create-only replaced existing destination")
	}
}

func TestGuestFileConcurrentCreateHasOneWinner(t *testing.T) {
	e, now := fileTestEngine(t)
	commands := []guestfile.Command{fileTestCommand(*now, "a", "put", "contended", []byte("first")), fileTestCommand(*now, "b", "put", "contended", []byte("second"))}
	start := make(chan struct{})
	done := make(chan struct {
		index  int
		result guestfile.Result
	}, 2)
	for index, command := range commands {
		go func(i int, c guestfile.Command) {
			<-start
			done <- struct {
				index  int
				result guestfile.Result
			}{i, e.handle(context.Background(), c)}
		}(index, command)
	}
	close(start)
	winner := -1
	for range commands {
		got := <-done
		c := commands[got.index]
		if got.result.Status == "completed" {
			fileCheck(t, c, got.result, "completed", "")
			if winner != -1 {
				t.Fatal("two create winners")
			}
			winner = got.index
		} else {
			fileCheck(t, c, got.result, "rejected", "already_exists")
		}
	}
	if winner < 0 {
		t.Fatal("no create winner")
	}
	data, err := os.ReadFile(filepath.Join(e.root, "workspace", "contended"))
	if err != nil || !bytes.Equal(data, commands[winner].Data) {
		t.Fatal("destination does not match sole winner")
	}
}

func TestGuestFilePathAndInodeAttacks(t *testing.T) {
	e, now := fileTestEngine(t)
	ctx := context.Background()
	seed := fileTestCommand(*now, "a", "put", "seed", []byte("secret"))
	fileCheck(t, seed, e.handle(ctx, seed), "completed", "")
	workspace := filepath.Join(e.root, "workspace")
	if err := os.Symlink("seed", filepath.Join(workspace, "symlink")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(workspace, "seed"), filepath.Join(workspace, "hardlink")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(workspace, "fifo"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(workspace, "directory"), 0700); err != nil {
		t.Fatal(err)
	}
	for i, name := range []string{"symlink", "hardlink", "fifo", "directory"} {
		c := fileTestCommand(*now, string("bcde"[i]), "get", name, nil)
		r := e.handle(ctx, c)
		if r.Status != "rejected" || len(r.Data) != 0 || (r.ErrorCode != "unsafe_path" && r.ErrorCode != "not_regular") {
			t.Fatalf("unsafe inode accepted: %s %+v", name, r)
		}
	}
	for _, name := range []string{"../seed", "/etc/passwd", ".", "..", "a/b", "a\x00b", strings.Repeat("a", 129)} {
		c := fileTestCommand(*now, "f", "get", name, nil)
		r := e.handle(ctx, c)
		if r.ErrorCode != "invalid_command" {
			t.Fatalf("unsafe name accepted: %q", name)
		}
	}
	// NO_XDEV is applied at the actual open helper, not just path validation.
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	opened, err := openFileAt(fd, "proc/version", unix.O_RDONLY, 0)
	if err == nil {
		unix.Close(opened)
		t.Fatal("cross-mount traversal allowed")
	}
	if !errors.Is(err, unix.EXDEV) {
		t.Fatalf("cross-mount error: %v", err)
	}
}

func TestGuestFileReadBoundsAndLostReadResult(t *testing.T) {
	e, now := fileTestEngine(t)
	ctx := context.Background()
	c := fileTestCommand(*now, "a", "put", "max", bytes.Repeat([]byte{7}, guestfile.MaxFileBytes))
	fileCheck(t, c, e.handle(ctx, c), "completed", "")
	get := fileTestCommand(*now, "b", "get", "max", nil)
	fileCheck(t, get, e.handle(ctx, get), "completed", "")
	if err := os.WriteFile(filepath.Join(e.root, "workspace", "large"), make([]byte, guestfile.MaxFileBytes+1), 0600); err != nil {
		t.Fatal(err)
	}
	large := fileTestCommand(*now, "c", "get", "large", nil)
	fileCheck(t, large, e.handle(ctx, large), "rejected", "too_large")
	interrupted := fileTestCommand(*now, "d", "get", "max", nil)
	e.fault = func(point string) error {
		if point == "before_result" {
			return errors.New("lost")
		}
		return nil
	}
	fileCheck(t, interrupted, e.handle(ctx, interrupted), "unknown", "interrupted")
	e.fault = nil
	if err := os.Remove(filepath.Join(e.root, "workspace", "max")); err != nil {
		t.Fatal(err)
	}
	fileCheck(t, interrupted, e.handle(ctx, interrupted), "unknown", "intent_without_result")
}

func TestGuestFileLockCancellationAndStagingSweep(t *testing.T) {
	e, now := fileTestEngine(t)
	ctx := context.Background()
	root, journal, workspace, err := e.open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	c := fileTestCommand(*now, "a", "put", "target", []byte("x"))
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	fileCheck(t, c, e.handle(canceled, c), "rejected", "canceled")
	unix.Close(workspace)
	unix.Close(journal)
	unix.Close(root)
	e.fault = func(point string) error {
		if point == "after_intent" {
			return errors.New("crash")
		}
		return nil
	}
	fileCheck(t, c, e.handle(ctx, c), "unknown", "interrupted")
	e.fault = nil
	temporary := filepath.Join(e.root, "workspace", ".agents-cloud-"+c.FileID+".tmp")
	if err = os.WriteFile(temporary, []byte("abandoned payload"), 0600); err != nil {
		t.Fatal(err)
	}
	// Bind the simulated abandoned inode exactly as the upload stage does before bytes.
	root, journal, workspace, err = e.open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	record, err := readRecord(journal, c.FileID+".json")
	if err != nil {
		t.Fatal(err)
	}
	staged, err := openFileAt(workspace, ".agents-cloud-"+c.FileID+".tmp", unix.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	st, err := privateStat(staged)
	unix.Close(staged)
	if err != nil {
		t.Fatal(err)
	}
	record.Intent.StagingDevice = uint64(st.Dev)
	record.Intent.StagingInode = st.Ino
	if err = e.persist(ctx, journal, record, false); err != nil {
		t.Fatal(err)
	}
	unix.Close(workspace)
	unix.Close(journal)
	unix.Close(root)

	pending := filepath.Join(e.root, ".agents-cloud-file", c.FileID+".pending")
	if err = os.WriteFile(pending, []byte("uncommitted result"), 0600); err != nil {
		t.Fatal(err)
	}
	fileCheck(t, c, e.handle(ctx, c), "unknown", "intent_without_result")
	for _, name := range []string{temporary, pending} {
		if _, err = os.Stat(name); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("abandoned bytes not swept")
		}
	}
}

func TestGuestFileSweepHonorsCancellationBeforeMutation(t *testing.T) {
	e, now := fileTestEngine(t)
	ctx := context.Background()
	c := fileTestCommand(*now, "a", "put", "target", []byte("x"))
	fileCheck(t, c, e.handle(ctx, c), "completed", "")
	path := filepath.Join(e.root, ".agents-cloud-file", c.FileID+".json")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	*now = c.PayloadExpiresAt()
	root, journal, workspace, err := e.open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(root)
	defer unix.Close(journal)
	defer unix.Close(workspace)
	canceled, cancel := context.WithCancel(ctx)
	defer cancel()
	e.fault = func(point string) error {
		if point == "sweep_record" {
			cancel()
		}
		return nil
	}
	if err = e.sweep(canceled, journal, workspace, *now); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled sweep: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("sweep mutated record after cancellation")
	}
}

func TestGuestFileDoesNotRemoveForeignOrReplacedTemporaries(t *testing.T) {
	for _, pending := range []string{"foreign.pending", strings.Repeat("b", 32) + ".pending"} {
		t.Run(pending, func(t *testing.T) {
			e, now := fileTestEngine(t)
			ctx := context.Background()
			c := fileTestCommand(*now, "a", "put", "target", []byte("x"))
			fileCheck(t, c, e.handle(ctx, c), "completed", "")
			path := filepath.Join(e.root, ".agents-cloud-file", pending)
			if err := os.WriteFile(path, []byte("foreign"), 0644); err != nil {
				t.Fatal(err)
			}
			r := e.handle(ctx, c)
			if r.Status != "unknown" {
				t.Fatalf("unsafe pending accepted: %+v", r)
			}
			if data, err := os.ReadFile(path); err != nil || string(data) != "foreign" {
				t.Fatal("foreign pending removed")
			}
		})
	}
	e, now := fileTestEngine(t)
	c := fileTestCommand(*now, "a", "put", "target", []byte("original"))
	temporary := filepath.Join(e.root, "workspace", ".agents-cloud-"+c.FileID+".tmp")
	e.fault = func(point string) error {
		if point == "before_rename" {
			if err := os.Rename(temporary, temporary+".detached"); err != nil {
				return err
			}
			return os.WriteFile(temporary, []byte("replacement"), 0600)
		}
		return nil
	}
	r := e.handle(context.Background(), c)
	fileCheck(t, c, r, "rejected", "io_failed")
	if data, err := os.ReadFile(temporary); err != nil || string(data) != "replacement" {
		t.Fatal("deferred cleanup removed replaced inode")
	}
	if _, err := os.Stat(filepath.Join(e.root, "workspace", "target")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("published replacement inode")
	}
	e.fault = nil
	if replay := e.handle(context.Background(), c); replay.Status != "unknown" {
		t.Fatal("sweep trusted replacement staging inode")
	}
	if data, err := os.ReadFile(temporary); err != nil || string(data) != "replacement" {
		t.Fatal("sweep removed replacement inode")
	}

}
