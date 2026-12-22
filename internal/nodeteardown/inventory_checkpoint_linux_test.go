package nodeteardown

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
	"golang.org/x/sys/unix"
)

func TestInventoryCheckpointFileShape(t *testing.T) {
	st := unix.Stat_t{Mode: unix.S_IFREG | 0600, Nlink: 1, Size: 1024}
	if !checkpointFileShape(st) {
		t.Fatal("maximum protected record refused")
	}
	for _, change := range []func(*unix.Stat_t){
		func(s *unix.Stat_t) { s.Uid++ },
		func(s *unix.Stat_t) { s.Gid++ },
		func(s *unix.Stat_t) { s.Nlink++ },
		func(s *unix.Stat_t) { s.Mode |= unix.S_ISUID },
		func(s *unix.Stat_t) { s.Mode |= 0100 },
		func(s *unix.Stat_t) { s.Size++ },
		func(s *unix.Stat_t) { s.Size = -1 },
	} {
		candidate := st
		change(&candidate)
		if checkpointFileShape(candidate) {
			t.Fatalf("unsafe checkpoint admitted: %+v", candidate)
		}
	}
}

// A timer may not have delivered cancellation by the deadline. The fourth
// deadline check is the final one after pread and the second identity walk.
type checkpointReadDeadline struct {
	context.Context
	checks int
}

func (c *checkpointReadDeadline) Deadline() (time.Time, bool) {
	c.checks++
	if c.checks >= 4 {
		return time.Now().Add(-time.Second), true
	}
	return time.Now().Add(time.Minute), true
}

func TestInventoryCheckpointFile(t *testing.T) {
	requireRoot(t)
	const path = "/authority/head"
	head := teardownproof.AssignmentHead{
		Anchor: teardownproof.AssignmentAnchor{
			NodeID: "node-1", InstallPlanSHA256: strings.Repeat("a", 64),
			GenerationSHA256: strings.Repeat("b", 64), Seq: 9, Hash: [32]byte{3},
		},
		AssignmentsSHA256: strings.Repeat("c", 64),
	}
	body, err := json.Marshal(head)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []string{"stable", "readonly", "maximum", "missing", "empty", "large", "directory",
		"hard link", "symlink", "ancestor symlink", "unsafe parent", "unsafe root", "unsafe file", "fifo",
		"dirty path", "relative path", "no deadline", "cancelled", "expired", "cancel before read", "late read", "closed", "short buffer",
		"replace file", "move parent", "rewrite", "change mode", "add link", "change mount", "change parent mode"} {
		t.Run(tc, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			// Keep the fixture on tmpfs even when the runner's default
			// temporary directory is a container overlay.
			root, err := os.MkdirTemp("/dev/shm", "inventory-checkpoint-")
			must(err)
			t.Cleanup(func() { must(os.RemoveAll(root)) })
			must(os.Mkdir(root+"/authority", 0700))
			fs, err := openFS(root, 0)
			must(err)
			defer fs.close()
			name, file := path, root+path
			must(os.WriteFile(file, body, 0600))
			refuseOpen := true
			switch tc {
			case "missing":
				must(os.Remove(file))
			case "empty":
				must(os.Truncate(file, 0))
			case "large":
				must(os.Truncate(file, 1025))
			case "directory":
				name = "/authority"
			case "hard link":
				must(os.Link(file, file+".alias"))
			case "symlink":
				must(os.Rename(file, file+".save"))
				must(os.Symlink("head.save", file))
			case "ancestor symlink":
				must(os.Rename(root+"/authority", root+"/save"))
				must(os.Symlink("save", root+"/authority"))
			case "unsafe parent":
				must(os.Chmod(root+"/authority", 0770))
			case "unsafe root":
				must(os.Chmod(root, 0777))
			case "unsafe file":
				must(os.Chmod(file, 0644))
			case "fifo":
				must(os.Remove(file))
				must(unix.Mkfifo(file, 0600))
			case "dirty path":
				name = "/authority/../authority/head"
			case "relative path":
				name = "authority/head"
			case "no deadline":
				ctx = context.Background()
			case "cancelled":
				cancel()
			case "expired":
				ctx = witnessPendingCancellation{t.Context(), time.Now().Add(-time.Second)}
			default:
				refuseOpen = false
			}
			if tc == "readonly" {
				must(os.Chmod(file, 0400))
			}
			if tc == "maximum" {
				must(os.Truncate(file, 1024))
			}
			pin, err := pinInventoryCheckpoint(ctx, fs, name)
			if pin != nil {
				defer pin.close()
			}
			if refuseOpen {
				if pin != nil || err != errInventoryPreview {
					t.Fatalf("unexpected open: %v", err)
				}
				return
			}
			must(err)
			dst := bytes.Repeat([]byte{0xEE}, checkpointReadSize)
			switch tc {
			case "stable", "readonly":
				w := inventoryWitness{checkpointSHA256: FileSHA256(body), readCheckpoint: pin.read}
				for i := 0; i < 3; i++ {
					a := head.Anchor
					got, err := teardownproof.ReadAssignmentCheckpoint(ctx, w.readCheckpoint, w.checkpointSHA256, a.NodeID, a.InstallPlanSHA256, a.GenerationSHA256)
					if err != nil || got != head {
						t.Fatalf("review %d: %+v, %v", i, got, err)
					}
				}
				return
			case "maximum":
				n, err := pin.read(ctx, dst)
				if n != 1024 || err != io.EOF || dst[n] != 0xEE {
					t.Fatalf("maximum length read: %d %v", n, err)
				}
				return
			case "closed":
				pin.close()
			case "cancel before read":
				cancel()
			case "short buffer":
				dst = dst[:1024]
			case "late read":
				ctx = &checkpointReadDeadline{Context: t.Context()}
			case "replace file":
				must(os.WriteFile(file+".new", body, 0600))
				must(os.Rename(file+".new", file))
			case "move parent":
				must(os.Rename(root+"/authority", root+"/save"))
				must(os.Mkdir(root+"/authority", 0700))
				must(os.Rename(root+"/save/head", file))
			case "rewrite":
				must(os.WriteFile(file, bytes.Repeat([]byte{'x'}, len(body)), 0600))
				must(os.Chtimes(file, time.Unix(1, 0), time.Unix(1, 0)))
			case "change mode":
				must(os.Chmod(file, 0400))
			case "add link":
				must(os.Link(file, file+".alias"))
			case "change mount":
				pin.mount++
			case "change parent mode":
				must(os.Chmod(root+"/authority", 0777))
			}
			if n, err := pin.read(ctx, dst); err != errInventoryPreview || n != 0 || !bytes.Equal(dst, bytes.Repeat([]byte{0xEE}, len(dst))) {
				t.Fatalf("partial or untrusted result: n=%d err=%v", n, err)
			}
		})
	}
}

func TestInventoryPairedRecordLimit(t *testing.T) {
	requireRoot(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	root, err := os.MkdirTemp("/dev/shm", "paired-record-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	fs, err := openFS(root, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer fs.close()
	const path = "/review"
	const limit = int64(maxPairedRecordBytes)
	if err := os.WriteFile(root+path, []byte{1}, 0600); err != nil {
		t.Fatal(err)
	}
	refuse := func(bound int64) {
		t.Helper()
		pin, err := pinInventoryInput(ctx, fs, path, bound)
		if pin != nil {
			pin.close()
		}
		if err != errInventoryPreview || pin != nil {
			t.Fatal("unexpected file admission", bound, err)
		}
	}
	// No general override for arbitrary larger configuration files.
	refuse(maxConfigFile + 1)
	refuse(limit + 1)
	if err := os.Truncate(root+path, limit); err != nil {
		t.Fatal(err)
	}
	refuse(maxConfigFile)
	refuse(checkpointReadSize - 1)
	pin, err := pinInventoryInput(ctx, fs, path, limit)
	if err != nil {
		t.Fatal(err)
	}
	defer pin.close()
	b, err := pin.contents(ctx)
	if err != nil || int64(len(b)) != limit || b[0] != 1 {
		t.Fatal("maximum review file refused", err)
	}
	if err := os.Truncate(root+path, limit+1); err != nil {
		t.Fatal(err)
	}
	if b, err := pin.contents(ctx); err != errInventoryPreview || b != nil {
		t.Fatal("grew beyond pinned limit")
	}
	refuse(limit)
}
