//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompletedShutdownDrainBindsBothBoots(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned /run fixture required")
	}
	for _, change := range []string{"valid", "missing_request", "missing_stop", "wrong_stop", "wrong_epoch", "unknown_phase", "forged_progress", "symlink", "hardlink", "canceled"} {
		t.Run(change, func(t *testing.T) {
			root, e := os.MkdirTemp("/run", "agents-cloud-shutdown-drain-")
			if e != nil {
				t.Fatal(e)
			}
			defer os.RemoveAll(root)
			dir := filepath.Join(root, "persistent-shutdown")
			persistent := filepath.Join(root, "persistent")
			for _, p := range []string{dir, persistent} {
				if e = os.Mkdir(p, 0700); e != nil {
					t.Fatal(e)
				}
			}
			write := func(path string, v any) {
				t.Helper()
				b, e := json.Marshal(v)
				if e != nil {
					t.Fatal(e)
				}
				if e = os.WriteFile(path, b, 0600); e != nil {
					t.Fatal(e)
				}
			}
			for _, id := range []string{strings.Repeat("a", 32), strings.Repeat("b", 32)} {
				stopped := stoppedObservation(observationFixture())
				stopped.OperationID = id
				evidence := shutdownTestEvidence(stopped)
				stopped.Shutdown = &evidence
				if !stopped.ValidObservation() {
					t.Fatal("invalid stop fixture")
				}
				intent := ShutdownEvidence{Version: 1, StopOperationID: evidence.StopOperationID, StartOperationID: id, StartCommandSHA256: evidence.StartCommandSHA256, GuestBootID: evidence.GuestBootID}
				request := intent
				request.AgentEpoch = evidence.AgentEpoch
				request.RequestSHA256 = evidence.RequestSHA256
				if id == strings.Repeat("b", 32) {
					switch change {
					case "wrong_stop":
						intent.StopOperationID = strings.Repeat("c", 32)
					case "wrong_epoch":
						request.AgentEpoch = strings.Repeat("c", 32)
					case "forged_progress":
						request.ProcessExited = true
					}
				}
				write(filepath.Join(dir, id+".intent.json"), shutdownRecord{1, "intent", intent})
				if change != "missing_request" {
					write(filepath.Join(dir, id+".request.json"), shutdownRecord{1, "request", request})
				}
				if change != "missing_stop" {
					write(filepath.Join(persistent, id+".stopped.json"), stopped)
				}
			}
			path := filepath.Join(dir, strings.Repeat("a", 32)+".request.json")
			switch change {
			case "unknown_phase":
				write(filepath.Join(dir, strings.Repeat("a", 32)+".fallback.json"), map[string]int{"version": 1})
			case "symlink":
				if e = os.Remove(path); e != nil {
					t.Fatal(e)
				}
				if e = os.Symlink("missing", path); e != nil {
					t.Fatal(e)
				}
			case "hardlink":
				if e = os.Link(path, filepath.Join(root, "link")); e != nil {
					t.Fatal(e)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if change == "canceled" {
				cancel()
			}
			e = VerifyCompletedShutdownHistory(ctx, root)
			if (e == nil) != (change == "valid") {
				t.Fatalf("%s accepted=%v error=%v", change, e == nil, e)
			}
		})
	}
}
