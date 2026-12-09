//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCollectedCheckpointGracefulShutdownDrain(t *testing.T) {
	for _, kind := range []string{"valid", "missing-stopped", "changed-request", "missing-request", "changed-terminal", "uncollected", "reintroduced-disk", "planted-transition-deletions"} {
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
			history, err := VerifyCollectedCheckpointHistory(context.Background(), p.Workspace)
			if err != nil || !history.CheckpointResumed[resume.Identity.OperationID] || history.CheckpointResumed[s.Manifest.Source.StartOperationID] {
				t.Fatal("incorrect collected terminal provenance", err)
			}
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
			if kind == "planted-transition-deletions" {
				// CKP-115: the transition-cleanup directory selects the
				// transition verifier. Planted on an ordinary collected owner
				// (or left by a crash before completed.json), it must refuse,
				// never fall back to the collected history.
				if err = os.Mkdir(filepath.Join(p.Workspace, "checkpoint-transition-deletions"), 0700); err != nil {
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

// Compose a real protected cold-origin/collected-source and restart lineage
// with two terminal checkpoint intervals. This exercises mixed shutdown receipt
// provenance; runtime identities are fixtures, not guest execution evidence.
func TestColdRestartCheckpointShutdownProvenance(t *testing.T) {
	for _, kind := range []string{"valid", "missing-ordinary", "substituted-ordinary", "missing-checkpoint-with-ordinary-decoy"} {
		t.Run(kind, func(t *testing.T) {
			p, a := coldOriginManagerFixture(t)
			restart := coldOriginRestartRecord(t, p, a)
			h := CheckpointDrainHistory{CheckpointResumed: map[string]bool{}, Operations: map[string]CheckpointDrainedOperation{}, DiskOwnerOperationID: a.ColdOperationID, ProfileSHA256: profileHash(p)}
			h.Operations[restart.Spec.OperationID] = CheckpointDrainedOperation{restart.Spec.CommandSHA256, profileHash(p), restart.PreparedAt, restart.PreparedAt.Add(time.Second)}
			var statuses []PersistentStatus
			var original PersistentStatus
			if e := execRead(filepath.Join(p.Workspace, "persistent", a.ColdOperationID+".stopped.json"), &original); e != nil {
				t.Fatal(e)
			}
			statuses = append(statuses, original)
			for i, id := range []string{strings.Repeat("4", 32), strings.Repeat("5", 32)} {
				st := observationFixture()
				st.OperationID = id
				st.CommandSHA256 = strings.Repeat(string(rune('a'+i)), 64)
				st.ProfileSHA256 = profileHash(p)
				st.StartedAt = restart.PreparedAt.Add(time.Duration(2+i*2) * time.Second)
				end := st.StartedAt.Add(time.Second)
				st.State = "stopped"
				st.StoppedAt = &end
				st.Evidence.CleanupVerified = true
				h.Operations[id] = CheckpointDrainedOperation{st.CommandSHA256, st.ProfileSHA256, st.StartedAt, end}
				h.CheckpointResumed[id] = true
				statuses = append(statuses, st)
			}
			if e := addCollectedPredecessors(context.Background(), p.Workspace, checkpointProjection{}, CheckpointCleanupResult{CompletedAt: restart.PreparedAt.Add(10 * time.Second)}, &h); e != nil {
				t.Fatal(e)
			}
			shutdown, _ := checkpointDirectory(p.Workspace, "persistent-shutdown")
			checkpoints, _ := checkpointDirectory(p.Workspace, "persistent-checkpoints")
			for i, st := range statuses {
				q := guestprotocol.ShutdownRequest{Version: 1, StopOperationID: strings.Repeat(string(rune('6'+i)), 32), StartOperationID: st.OperationID, StartCommandSHA256: st.CommandSHA256, GuestBootID: st.GuestBootID, AgentEpoch: strings.Repeat("7", 32)}
				zero := 0
				st.Shutdown = &ShutdownEvidence{Version: 1, StopOperationID: q.StopOperationID, StartOperationID: q.StartOperationID, StartCommandSHA256: q.StartCommandSHA256, GuestBootID: q.GuestBootID, AgentEpoch: q.AgentEpoch, RequestSHA256: q.SHA256(), GuestAccepted: true, GuestDrained: true, GuestSynced: true, ProcessExited: true, ExitCode: &zero, Outcome: "guest_shutdown_observed"}
				intent := ShutdownEvidence{Version: 1, StopOperationID: q.StopOperationID, StartOperationID: q.StartOperationID, StartCommandSHA256: q.StartCommandSHA256, GuestBootID: q.GuestBootID}
				request := intent
				request.AgentEpoch = q.AgentEpoch
				request.RequestSHA256 = q.SHA256()
				for phase, evidence := range map[string]ShutdownEvidence{"intent": intent, "request": request} {
					if e := writeExclusive(shutdown, st.OperationID+"."+phase+".json", shutdownRecord{Version: 1, Phase: phase, Evidence: evidence}); e != nil {
						t.Fatal(e)
					}
				}
				terminal := filepath.Join(checkpoints, st.OperationID+".checkpoint-stopped.json")
				if i == 0 {
					terminal = filepath.Join(p.Workspace, "persistent", st.OperationID+".stopped.json")
				}
				if i == 0 && kind == "substituted-ordinary" {
					st.CommandSHA256 = strings.Repeat("f", 64)
				}
				raw, e := json.Marshal(st)
				if e != nil {
					t.Fatal(e)
				}
				if e = os.WriteFile(terminal, raw, 0600); e != nil {
					t.Fatal(e)
				}
				if i == 0 && kind == "missing-ordinary" {
					if e = os.Remove(terminal); e != nil {
						t.Fatal(e)
					}
				}
				if i == 1 && kind == "missing-checkpoint-with-ordinary-decoy" {
					if e = os.Remove(terminal); e != nil {
						t.Fatal(e)
					}
					if e = os.WriteFile(filepath.Join(p.Workspace, "persistent", st.OperationID+".stopped.json"), raw, 0600); e != nil {
						t.Fatal(e)
					}
				}
			}
			e := verifyCompletedShutdownHistory(context.Background(), p.Workspace, &h)
			if (e == nil) != (kind == "valid") {
				t.Fatalf("%s: %v", kind, e)
			}
		})
	}
}
