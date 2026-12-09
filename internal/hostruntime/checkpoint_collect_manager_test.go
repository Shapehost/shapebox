package hostruntime

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

func collectGraph(c CheckpointCollectCommand, r CheckpointCollectResult) checkpointProjection {
	return checkpointProjection{
		suspended: map[string]SuspendResult{c.Target.Command.Source.SuspendOperationID: c.Target, c.Successor.Command.Source.SuspendOperationID: c.Successor},
		resumed:   map[string]ResumeResult{c.Resume.Command.Identity.OperationID: c.Resume},
		exited:    map[string]checkpoint.ExitProof{c.Resume.Command.Identity.OperationID: c.Successor.SourceExit},
		owners:    map[string]checkpoint.Ownership{c.Target.Command.Source.SuspendOperationID: r.Collection.Ownership},
	}
}

func TestCheckpointCollectManagerRequiresProtectedExactEdge(t *testing.T) {
	c, r := checkpointCollectFixture()
	for _, kind := range []string{"valid", "unrelated-active", "target-missing", "successor-missing", "resume-missing", "exit-missing", "owner-exit-missing", "changed-successor", "changed-local-exit", "changed-profile"} {
		t.Run(kind, func(t *testing.T) {
			g := collectGraph(c, r)
			profile := c.ProfileSHA256
			switch kind {
			case "unrelated-active":
				g.active = true
			case "target-missing":
				delete(g.suspended, c.Target.Command.Source.SuspendOperationID)
			case "successor-missing":
				delete(g.suspended, c.Successor.Command.Source.SuspendOperationID)
			case "resume-missing":
				delete(g.resumed, c.Resume.Command.Identity.OperationID)
			case "exit-missing":
				delete(g.exited, c.Resume.Command.Identity.OperationID)
			case "owner-exit-missing":
				o := g.owners[c.Target.Command.Source.SuspendOperationID]
				o.ResumeExit = nil
				g.owners[c.Target.Command.Source.SuspendOperationID] = o
			case "changed-successor":
				s := c.Successor
				s.SourceExit.Runtime.StartTicks++
				g.suspended[c.Successor.Command.Source.SuspendOperationID] = s
			case "changed-local-exit":
				e := c.Successor.SourceExit
				e.Runtime.PID++
				g.exited[c.Resume.Command.Identity.OperationID] = e
			case "changed-profile":
				profile = "wrong"
			}
			want := kind == "valid" || kind == "unrelated-active"
			if got := checkpointCollectMatches(c, profile, g); got != want {
				t.Fatalf("edge match=%v want=%v", got, want)
			}
		})
	}
}

// This is protected metadata replay, not a VMM/deletion acceptance fixture.
// It reconstructs the completed store stage and proves that no host receipt is
// accepted until both target payload paths are absent and exact intents agree.
func TestCheckpointCollectCompletedMetadataRequiresEveryRemoval(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("kernel resource absence requires Linux")
	}
	for _, kind := range []string{"valid", "missing-intent", "changed-intent", "missing-store-receipt", "runtime-reintroduced", "capture-reintroduced", "store-reintroduced", "incomplete"} {
		t.Run(kind, func(t *testing.T) {
			p, _, _, _ := checkpointProjectionFixture(t)
			c, r := checkpointCollectFixture()
			storePath := filepath.Join(p.Workspace, "checkpoint-artifacts")
			// Replace only this disposable test fixture's synthetic store, never a lab
			// workspace. The supplied manifest metadata is explicitly not boot proof.
			if err := os.RemoveAll(storePath); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(storePath, 0700); err != nil {
				t.Fatal(err)
			}
			write := func(path string, value any) {
				t.Helper()
				raw, err := json.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(path, append(raw, '\n'), 0600); err != nil {
					t.Fatal(err)
				}
			}
			write(filepath.Join(storePath, c.Target.Manifest.CheckpointID+".ownership.json"), r.Collection.Ownership)
			write(filepath.Join(storePath, c.Target.Manifest.CheckpointID+".collected.json"), r.Collection)
			dir, err := checkpointDirectory(p.Workspace, "checkpoint-collections")
			if err != nil {
				t.Fatal(err)
			}
			intent, completed := checkpointCollectPaths(p.Workspace, c.Target.Manifest.CheckpointID)
			write(intent, c)
			write(completed, r)
			_ = dir
			switch kind {
			case "missing-intent":
				if err = os.Remove(intent); err != nil {
					t.Fatal(err)
				}
			case "changed-intent":
				changed := c
				changed.OperationID = "99999999999999999999999999999999"
				write(intent, changed)
			case "missing-store-receipt":
				if err = os.Remove(filepath.Join(storePath, c.Target.Manifest.CheckpointID+".collected.json")); err != nil {
					t.Fatal(err)
				}
			case "runtime-reintroduced":
				err = os.MkdirAll(filepath.Join(p.Workspace, "persistent-disks", c.Resume.Command.Identity.OperationID), 0700)
			case "capture-reintroduced":
				err = os.MkdirAll(filepath.Join(p.Workspace, "checkpoint-captures", c.Target.Manifest.CheckpointID), 0700)
			case "store-reintroduced":
				err = os.Mkdir(filepath.Join(storePath, c.Target.Manifest.CheckpointID), 0700)
			case "incomplete":
				r.BackingRemoved = false
				write(completed, r)
			}
			if err != nil {
				t.Fatal(err)
			}
			got, done, err := readCheckpointCollected(context.Background(), p, c)
			if kind == "valid" {
				if err != nil || !done || got.Command.SHA256() != c.SHA256() {
					t.Fatalf("exact replay done=%v err=%v", done, err)
				}
			} else if err == nil || done {
				t.Fatalf("incomplete/substituted removal accepted done=%v err=%v", done, err)
			}
		})
	}
}
