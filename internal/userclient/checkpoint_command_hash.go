package userclient

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"

	"github.com/ccycv/agents-cloud/internal/machines"
)

// CommandHash names one CP-admitted command exactly as an installed node-agent
// delivery selects it. It is derived offline from a saved admission (or
// disposal status) response and carries no authority: the node re-fetches the
// command over its own mTLS channel and refuses any other hash.
type CommandHash struct {
	Version       int    `json:"version"`
	Kind          string `json:"kind"`
	NodeCommand   string `json:"node_command"`
	Phase         string `json:"phase,omitempty"`
	OperationID   string `json:"operation_id"`
	CheckpointID  string `json:"checkpoint_id"`
	NodeID        string `json:"node_id"`
	CommandSHA256 string `json:"command_sha256"`
}

// CheckpointCommandHashKinds lists the accepted --kind values. Each maps to
// the node-agent subcommand (and --phase) whose --command-sha256 it feeds.
func CheckpointCommandHashKinds() []string {
	return []string{"resume-retirement", "resume-disposal", "transition-resume", "transition-collect", "transition-cleanup", "transition-terminal", "transition-ambiguous", "transition-disposal", "transition-ambiguous-disposal", "transition-predecessor-disposal"}
}

// CheckpointCommandHash decodes one saved response strictly into the CP's own
// response types and returns the typed SHA256() of the embedded command: the
// same method, over the same Go type, that the node-agent recomputes before it
// journals a selection (internal/nodeclient/checkpoint.go binding()). A typed
// SHA256() returns "" for an invalid command, which is refused here. Unknown
// fields are refused, so a response from a different release cannot yield a
// hash computed over silently dropped fields.
func CheckpointCommandHash(kind string, raw []byte) (CommandHash, error) {
	out := CommandHash{Version: 1, Kind: kind, NodeCommand: "checkpoint-transition-deliver", Phase: kind}
	var e error
	switch kind {
	case "resume-retirement":
		var o machines.CheckpointOperation
		if e = decodeAdmission(raw, "checkpoint", &o); e != nil {
			return CommandHash{}, e
		}
		c := o.ResumeRetirementCommand
		if c == nil {
			return CommandHash{}, errors.New("response carries no resume retirement command")
		}
		// checkpointAssigned binds the delivered operation to its checkpoint and node.
		if o.ID != c.Resume.Manifest.CheckpointID || o.NodeID != c.Resume.Manifest.Source.NodeID {
			return CommandHash{}, errors.New("retirement command differs from its checkpoint")
		}
		out.NodeCommand = "checkpoint-recovery-deliver"
		out.OperationID, out.CheckpointID, out.NodeID, out.CommandSHA256 = c.OperationID, o.ID, c.Resume.Manifest.Source.NodeID, c.SHA256()
	case "resume-disposal":
		var o machines.ResumeDisposalOperation
		if e = decodeAdmission(raw, "disposal", &o); e != nil {
			return CommandHash{}, e
		}
		q := o.Command
		// The same static binding DeliverHistoricalCheckpoint checks before journaling.
		if !q.Valid() || o.OperationID != q.OperationID || o.CheckpointID != q.Retirement.Command.Resume.Manifest.CheckpointID || o.RetirementOperationID != q.Retirement.Command.OperationID || o.ResumeOperationID != q.Retirement.Command.Resume.Identity.OperationID || o.CopyDiskMiB != q.CopyBudgetMiB() {
			return CommandHash{}, errors.New("disposal command differs from its operation")
		}
		out.NodeCommand = "checkpoint-recovery-deliver"
		out.OperationID, out.CheckpointID, out.NodeID, out.CommandSHA256 = q.OperationID, o.CheckpointID, q.Retirement.Command.Resume.Manifest.Source.NodeID, q.SHA256()
	case "transition-resume":
		var o machines.TransitionOperation
		if e = decodeAdmission(raw, "checkpoint", &o); e != nil {
			return CommandHash{}, e
		}
		c := o.Command
		// DeliverTransitionResume selects by checkpoint and accepts only a v7 command.
		if c.Version != 7 || c.CheckpointTransition == nil || !c.Valid() || o.CheckpointID != c.CheckpointTransition.Manifest.CheckpointID {
			return CommandHash{}, errors.New("transition command differs from its checkpoint")
		}
		out.NodeCommand, out.Phase = "checkpoint-transition-resume", ""
		out.OperationID, out.CheckpointID, out.NodeID, out.CommandSHA256 = c.OperationID, o.CheckpointID, c.NodeID, c.SHA256()
	case "transition-collect":
		var o machines.TransitionCollectOperation
		if e = decodeAdmission(raw, "checkpoint", &o); e != nil {
			return CommandHash{}, e
		}
		q := o.Command
		out.OperationID, out.CheckpointID, out.NodeID, out.CommandSHA256 = q.OperationID, o.CheckpointID, q.Resume.Command.Manifest.Source.NodeID, q.SHA256()
	case "transition-cleanup":
		var o machines.TransitionCleanupOperation
		if e = decodeAdmission(raw, "checkpoint", &o); e != nil {
			return CommandHash{}, e
		}
		q := o.Command
		out.OperationID, out.CheckpointID, out.NodeID, out.CommandSHA256 = q.OperationID, o.CheckpointID, q.NodeID, q.SHA256()
	case "transition-terminal":
		// Terminal, repair and no-delivery admissions all answer a terminal operation.
		var o machines.TransitionTerminalOperation
		if e = decodeAdmission(raw, "checkpoint", &o); e != nil {
			return CommandHash{}, e
		}
		q := o.Command
		out.OperationID, out.CheckpointID, out.NodeID, out.CommandSHA256 = q.OperationID, o.CheckpointID, q.Resume.Manifest.Source.NodeID, q.SHA256()
	case "transition-ambiguous":
		var o machines.TransitionAmbiguousOperation
		if e = decodeAdmission(raw, "checkpoint", &o); e != nil {
			return CommandHash{}, e
		}
		q := o.Command
		out.OperationID, out.CheckpointID, out.NodeID, out.CommandSHA256 = q.OperationID, o.CheckpointID, q.Execution.Request.Command.Manifest.Source.NodeID, q.SHA256()
	case "transition-disposal":
		var o machines.TransitionDisposalOperation
		if e = decodeAdmission(raw, "checkpoint", &o); e != nil {
			return CommandHash{}, e
		}
		q := o.Command
		out.OperationID, out.CheckpointID, out.NodeID, out.CommandSHA256 = q.OperationID, o.CheckpointID, q.Retirement.Command.Resume.Manifest.Source.NodeID, q.SHA256()
	case "transition-ambiguous-disposal":
		var o machines.TransitionAmbiguousDisposalOperation
		if e = decodeAdmission(raw, "checkpoint", &o); e != nil {
			return CommandHash{}, e
		}
		q := o.Command
		out.OperationID, out.CheckpointID, out.NodeID, out.CommandSHA256 = q.OperationID, o.CheckpointID, q.Retirement.Command.Execution.Request.Command.Manifest.Source.NodeID, q.SHA256()
	case "transition-predecessor-disposal":
		var o machines.TransitionPredecessorDisposalOperation
		if e = decodeAdmission(raw, "checkpoint", &o); e != nil {
			return CommandHash{}, e
		}
		q := o.Command
		out.OperationID, out.CheckpointID, out.NodeID, out.CommandSHA256 = q.OperationID, o.CheckpointID, q.Transition.Manifest.Source.NodeID, q.SHA256()
	default:
		return CommandHash{}, errors.New("unsupported command hash kind")
	}
	// Every node delivery requires exact lowercase 32/64-hex identities; an
	// invalid command has an empty typed hash.
	if !recoveryHash.MatchString(out.CommandSHA256) || !recoveryNode.MatchString(out.OperationID) || !recoveryNode.MatchString(out.CheckpointID) || out.NodeID == "" || len(out.NodeID) > 128 {
		return CommandHash{}, errors.New("response carries no valid admitted command")
	}
	return out, nil
}

// decodeAdmission accepts exactly {"<field>": {...}} with an optional boolean
// "replayed", as the CP writes admission and status responses.
func decodeAdmission(raw []byte, field string, value any) error {
	if len(raw) == 0 || len(raw) > maxDocument+1 {
		return errors.New("admission response must be 1..2097153 bytes")
	}
	var envelope map[string]json.RawMessage
	d := json.NewDecoder(bytes.NewReader(raw))
	if d.Decode(&envelope) != nil || envelope == nil {
		return errors.New("invalid admission response")
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return errors.New("trailing admission response data")
	}
	body, ok := envelope[field]
	if !ok || bytes.Equal(bytes.TrimSpace(body), []byte("null")) {
		return errors.New("admission response lacks its " + field)
	}
	for k, v := range envelope {
		var replayed bool
		if k != field && (k != "replayed" || json.Unmarshal(v, &replayed) != nil) {
			return errors.New("unexpected admission response field")
		}
	}
	d = json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if d.Decode(value) != nil {
		return errors.New("admission response does not match the requested kind")
	}
	return nil
}
