//go:build linux

package hostruntime

import (
	"context"
	"github.com/ccycv/agents-cloud/internal/guestprotocol"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCollectedCheckpointGracefulShutdownDrain(t *testing.T) {
	for _, kind := range []string{"valid", "missing-stopped", "changed-request", "missing-request", "changed-terminal", "uncollected", "reintroduced-disk"} {
		t.Run(kind, func(t *testing.T) {
			p, s := checkpointDrainFixture(t)
			entries, err := os.ReadDir(filepath.Join(p.Workspace, "persistent-checkpoints"))
			if err != nil {
				t.Fatal(err)
			}
			var result ResumeResult
			for _, e := range entries {
				if strings.HasSuffix(e.Name(), ".resumed.json") {
					if err = execRead(filepath.Join(p.Workspace, "persistent-checkpoints", e.Name()), &result); err != nil {
						t.Fatal(err)
					}
				}
			}
			resume := result.Command
			stopped := result.Status
			ended := resume.IssuedAt.Add(time.Second)
			stopped.State = "stopped"
			stopped.StoppedAt = &ended
			stopped.Evidence.CleanupVerified = true
			q := guestprotocol.ShutdownRequest{Version: 1, StopOperationID: strings.Repeat("8", 32), StartOperationID: stopped.OperationID, StartCommandSHA256: stopped.CommandSHA256, GuestBootID: stopped.GuestBootID, AgentEpoch: strings.Repeat("7", 32)}
			zero := 0
			stopped.Shutdown = &ShutdownEvidence{Version: 1, StopOperationID: q.StopOperationID, StartOperationID: q.StartOperationID, StartCommandSHA256: q.StartCommandSHA256, GuestBootID: q.GuestBootID, AgentEpoch: q.AgentEpoch, RequestSHA256: q.SHA256(), GuestAccepted: true, GuestDrained: true, GuestSynced: true, ProcessExited: true, ExitCode: &zero, Outcome: "guest_shutdown_observed"}
			if !checkpointStoppedMatches(stopped, result) {
				t.Fatal("bad terminal fixture")
			}
			dir := filepath.Join(p.Workspace, "persistent-checkpoints")
			if err = writeExclusive(dir, stopped.OperationID+".checkpoint-stop-intent.json", checkpointStopIntent{Version: 1, StopOperationID: q.StopOperationID, Runtime: result.Runtime}); err != nil {
				t.Fatal(err)
			}
			if kind == "changed-terminal" {
				stopped.CommandSHA256 = strings.Repeat("f", 64)
			}
			if kind != "missing-stopped" {
				if err = writeExclusive(dir, stopped.OperationID+".checkpoint-stopped.json", stopped); err != nil {
					t.Fatal(err)
				}
			}
			dir, err = checkpointDirectory(p.Workspace, "persistent-shutdown")
			if err != nil {
				t.Fatal(err)
			}
			intent := ShutdownEvidence{Version: 1, StopOperationID: q.StopOperationID, StartOperationID: q.StartOperationID, StartCommandSHA256: q.StartCommandSHA256, GuestBootID: q.GuestBootID}
			request := intent
			request.AgentEpoch = q.AgentEpoch
			request.RequestSHA256 = q.SHA256()
			if kind == "changed-request" {
				request.RequestSHA256 = strings.Repeat("f", 64)
			}
			if err = writeExclusive(dir, stopped.OperationID+".intent.json", shutdownRecord{Version: 1, Phase: "intent", Evidence: intent}); err != nil {
				t.Fatal(err)
			}
			if kind != "missing-request" {
				if err = writeExclusive(dir, stopped.OperationID+".request.json", shutdownRecord{Version: 1, Phase: "request", Evidence: request}); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "uncollected" {
				if err = os.Remove(filepath.Join(p.Workspace, "checkpoint-artifacts", s.Manifest.CheckpointID+".collected.json")); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "reintroduced-disk" {
				if err = os.MkdirAll(filepath.Join(p.Workspace, "persistent-disks", stopped.OperationID), 0700); err != nil {
					t.Fatal(err)
				}
			}
			err = VerifyCompletedShutdownHistory(context.Background(), p.Workspace)
			if kind == "valid" {
				if err != nil {
					t.Fatal("checkpoint shutdown refused", err)
				}
			} else if err == nil {
				t.Fatal("unsafe shutdown accepted")
			}
			if _, err = os.Stat(filepath.Join(p.Workspace, "persistent", stopped.OperationID+".stopped.json")); !os.IsNotExist(err) {
				t.Fatal("ordinary stopped journal fabricated", err)
			}
		})
	}
}
