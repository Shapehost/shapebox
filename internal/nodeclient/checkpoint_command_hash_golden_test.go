package nodeclient

import (
	"encoding/json"
	"testing"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/transitiontest/admissiontest"
)

func decodeGoldenAdmission(t *testing.T, c admissiontest.Case, value any) {
	t.Helper()
	var envelope map[string]json.RawMessage
	if json.Unmarshal(c.Body, &envelope) != nil || json.Unmarshal(envelope[c.Envelope], value) != nil {
		t.Fatal(c.Kind, "golden response decode")
	}
}

// The node-agent's own selection must reproduce the golden hashes that
// `shapebox checkpoint command-hash` prints (internal/userclient tests assert the
// same literals). Each state is built from the CP's command exactly as the
// matching delivery path journals it, then bound with binding(), the identity
// every delivery compares against --operation and --command-sha256.
func TestNodeDeliverySelectionMatchesGoldenCommandHashes(t *testing.T) {
	cases := admissiontest.Cases()
	if len(cases) != 10 {
		t.Fatal("golden kinds changed", len(cases))
	}
	for _, c := range cases {
		t.Run(c.Kind, func(t *testing.T) {
			var s checkpointState
			switch c.Kind {
			case "resume-retirement":
				var o machines.CheckpointOperation
				decodeGoldenAdmission(t, c, &o)
				var e error
				if s, e = checkpointAssigned(o); e != nil {
					t.Fatal(e)
				}
			case "resume-disposal":
				var o machines.ResumeDisposalOperation
				decodeGoldenAdmission(t, c, &o)
				s = checkpointState{Version: 1, Phase: c.Kind, CheckpointID: o.CheckpointID, SHA256: o.Command.SHA256(), ResumeDisposal: &resumeDisposalState{Command: o.Command}}
			case "transition-resume":
				var o machines.TransitionOperation
				decodeGoldenAdmission(t, c, &o)
				s = checkpointState{Version: 1, Phase: c.Kind, CheckpointID: o.CheckpointID, SHA256: o.Command.SHA256(), TransitionResume: &transitionResumeState{Command: o.Command}}
				node, _ := transitionNodeCommand(t)
				if node.SHA256() != c.CommandSHA256 {
					t.Fatal("node transition fixture diverged from the shared golden command")
				}
			case "transition-collect":
				var o machines.TransitionCollectOperation
				decodeGoldenAdmission(t, c, &o)
				q := o.Command
				s = checkpointState{Version: 1, Phase: c.Kind, CheckpointID: q.Resume.Command.Manifest.CheckpointID, SHA256: c.CommandSHA256, TransitionCollect: &transitionCollectState{Command: &q}}
			case "transition-cleanup":
				var o machines.TransitionCleanupOperation
				decodeGoldenAdmission(t, c, &o)
				q := o.Command
				s = checkpointState{Version: 1, Phase: c.Kind, CheckpointID: q.Checkpoints[0].CheckpointID, SHA256: c.CommandSHA256, TransitionCleanup: &transitionCleanupState{Command: &q}}
			case "transition-terminal":
				var o machines.TransitionTerminalOperation
				decodeGoldenAdmission(t, c, &o)
				s = checkpointState{Version: 1, Phase: c.Kind, CheckpointID: o.Command.Resume.Manifest.CheckpointID, SHA256: c.CommandSHA256, TransitionTerminal: &transitionTerminalState{Command: o.Command}}
			case "transition-ambiguous":
				var o machines.TransitionAmbiguousOperation
				decodeGoldenAdmission(t, c, &o)
				s = checkpointState{Version: 1, Phase: c.Kind, CheckpointID: o.Command.Execution.Request.Command.Manifest.CheckpointID, SHA256: c.CommandSHA256, TransitionAmbiguous: &transitionAmbiguousState{Command: o.Command}}
			case "transition-disposal":
				var o machines.TransitionDisposalOperation
				decodeGoldenAdmission(t, c, &o)
				s = checkpointState{Version: 1, Phase: c.Kind, CheckpointID: o.Command.Retirement.Command.Resume.Manifest.CheckpointID, SHA256: c.CommandSHA256, TransitionDisposal: &transitionDisposalState{Command: o.Command}}
			case "transition-ambiguous-disposal":
				var o machines.TransitionAmbiguousDisposalOperation
				decodeGoldenAdmission(t, c, &o)
				s = checkpointState{Version: 1, Phase: c.Kind, CheckpointID: o.Command.Retirement.Command.Execution.Request.Command.Manifest.CheckpointID, SHA256: c.CommandSHA256, TransitionAmbiguousDisposal: &transitionAmbiguousDisposalState{Command: o.Command}}
			case "transition-predecessor-disposal":
				var o machines.TransitionPredecessorDisposalOperation
				decodeGoldenAdmission(t, c, &o)
				s = checkpointState{Version: 1, Phase: c.Kind, CheckpointID: o.Command.Transition.Manifest.CheckpointID, SHA256: c.CommandSHA256, TransitionPredecessorDisposal: &transitionPredecessorDisposalState{Command: o.Command}}
			default:
				t.Fatal("unhandled golden kind")
			}
			node, _, op, hash := s.binding()
			if !s.valid() || hash != c.CommandSHA256 || s.SHA256 != c.CommandSHA256 || op != c.OperationID || node != c.NodeID || s.CheckpointID != c.CheckpointID {
				t.Fatalf("node selection differs: valid=%v hash=%s op=%s node=%s checkpoint=%s", s.valid(), hash, op, node, s.CheckpointID)
			}
			// The printed phase must be one the named node-agent subcommand accepts.
			switch c.NodeCommand {
			case "checkpoint-recovery-deliver":
				if c.Phase != "resume-retirement" && c.Phase != "resume-disposal" {
					t.Fatal("phase", c.Phase)
				}
			case "checkpoint-transition-deliver":
				if !ValidTransitionRecoveryPhase(c.Phase) {
					t.Fatal("phase", c.Phase)
				}
			case "checkpoint-transition-resume":
				if c.Phase != "" {
					t.Fatal("phase", c.Phase)
				}
			default:
				t.Fatal("node command", c.NodeCommand)
			}
		})
	}
}
