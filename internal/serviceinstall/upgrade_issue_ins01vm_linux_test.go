//go:build linux && integration && ins01vm

package serviceinstall

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestINS01VMGrantWatch(t *testing.T) {
	for _, name := range []string{"stable", "node", "helper", "agent", "queued"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			agent := filepath.Join(root, "state")
			if err := os.Mkdir(agent, 0700); err != nil {
				t.Fatal(err)
			}
			ctx, lose := context.WithCancel(t.Context())
			defer lose()
			live := [2]int{os.Getpid(), os.Getpid()}
			want := ""
			var exit func()
			if name == "node" || name == "helper" {
				// Closing stdin lets this process exit without a signal.
				cmd := exec.CommandContext(t.Context(), "/bin/cat")
				in, err := cmd.StdinPipe()
				if err != nil {
					t.Fatal(err)
				}
				if err = cmd.Start(); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if cmd.ProcessState == nil {
						in.Close()
						_ = cmd.Wait()
					}
				})
				if name == "node" {
					live[0] = cmd.Process.Pid
				} else {
					live[1] = cmd.Process.Pid
				}
				want = "issue-" + name + "-exit"
				exit = func() {
					in.Close()
					if err := cmd.Wait(); err != nil {
						t.Fatal(err)
					}
				}
			}
			closeWatch, reason := ins01WatchGrant(agent, live, lose)
			if reason != "" {
				t.Fatal(reason)
			}
			defer func() {
				if closeWatch != nil {
					closeWatch()
				}
			}()
			switch name {
			case "stable":
				if err := os.WriteFile(filepath.Join(root, "sibling"), []byte("ok"), 0600); err != nil {
					t.Fatal(err)
				}
			case "agent", "queued":
				want = "issue-agent-event"
				if err := os.WriteFile(filepath.Join(agent, "record"), []byte("changed"), 0600); err != nil {
					t.Fatal(err)
				}
			default:
				exit()
			}
			if name != "stable" && name != "queued" {
				select {
				case <-ctx.Done():
				case <-time.After(2 * time.Second):
					t.Fatal("observer still live")
				}
			}
			got := closeWatch()
			closeWatch = nil
			if got != want || (ctx.Err() != nil) != (want != "") {
				t.Fatalf("watch returned %q, want %q (observer %v)", got, want, ctx.Err())
			}
		})
	}
}
