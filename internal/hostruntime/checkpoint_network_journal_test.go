package hostruntime

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestCheckpointNetworkJournalPartialPhasesAndCompletion(t *testing.T) {
	for _, phase := range []int{0, 1, 2, 3} {
		t.Run(string(rune('0'+phase)), func(t *testing.T) {
			c, p := networkRestoreProofFixture()
			workspace := checkpointNetworkJournalWorkspace(t)
			if e := os.Chmod(workspace, 0700); e != nil {
				t.Fatal(e)
			}
			dir, e := checkpointDirectory(workspace, "checkpoint-network")
			if e != nil {
				t.Fatal(e)
			}
			g := checkpointProjection{resumes: map[string]ResumeCommand{c.Identity.OperationID: c}, resumed: map[string]ResumeResult{}}
			id := c.Identity.OperationID
			if phase >= 1 {
				if e = writeExclusive(dir, id+".request.json", checkpointNetworkIntent{1, c.ManifestSHA256, p.Stage, p.Request}); e != nil {
					t.Fatal(e)
				}
			}
			if phase >= 2 {
				if e = writeExclusive(dir, id+".ack.json", p.Acknowledgement); e != nil {
					t.Fatal(e)
				}
			}
			if phase >= 3 {
				if e = writeExclusive(dir, id+".active.json", p); e != nil {
					t.Fatal(e)
				}
			}
			if e = verifyCheckpointNetworkHistory(context.Background(), workspace, g); e != nil {
				t.Fatal("retained partial state refused", e)
			}
			g.resumed[id] = ResumeResult{Command: c, Status: PersistentStatus{Evidence: Evidence{CheckpointNetwork: &p}}}
			e = verifyCheckpointNetworkHistory(context.Background(), workspace, g)
			if (phase == 3) != (e == nil) {
				t.Fatalf("phase %d completion: %v", phase, e)
			}
		})
	}
}
func TestCheckpointNetworkJournalRejectsForeignOrSkippedPhase(t *testing.T) {
	for _, fault := range []string{"foreign", "ack-only", "active-without-ack", "wrong-request", "wrong-ack", "symlink"} {
		t.Run(fault, func(t *testing.T) {
			c, p := networkRestoreProofFixture()
			workspace := checkpointNetworkJournalWorkspace(t)
			os.Chmod(workspace, 0700)
			dir, e := checkpointDirectory(workspace, "checkpoint-network")
			if e != nil {
				t.Fatal(e)
			}
			id := c.Identity.OperationID
			g := checkpointProjection{resumes: map[string]ResumeCommand{id: c}, resumed: map[string]ResumeResult{}}
			intent := checkpointNetworkIntent{1, c.ManifestSHA256, p.Stage, p.Request}
			if fault == "wrong-request" {
				intent.Request.Generation++
			}
			if fault != "ack-only" {
				if e = writeExclusive(dir, id+".request.json", intent); e != nil {
					t.Fatal(e)
				}
			}
			switch fault {
			case "foreign":
				e = writeExclusive(dir, "foreign.json", intent)
			case "ack-only":
				e = writeExclusive(dir, id+".ack.json", p.Acknowledgement)
			case "active-without-ack":
				e = writeExclusive(dir, id+".active.json", p)
			case "wrong-ack":
				ack := p.Acknowledgement
				ack.Observed.IfIndex++
				e = writeExclusive(dir, id+".ack.json", ack)
			case "symlink":
				e = os.Symlink(filepath.Join(dir, id+".request.json"), filepath.Join(dir, id+".ack.json"))
			}
			if e != nil {
				t.Fatal(e)
			}
			if e = verifyCheckpointNetworkHistory(context.Background(), workspace, g); e == nil {
				t.Fatal("unsafe journal accepted")
			}
		})
	}
}

func checkpointNetworkJournalWorkspace(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root-owned protected journal namespace required")
	}
	workspace, e := os.MkdirTemp("/run", "agents-checkpoint-network-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(workspace) })
	return workspace
}
