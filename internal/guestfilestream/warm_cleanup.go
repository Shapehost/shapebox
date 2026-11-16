package guestfilestream

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/ccycv/agents-cloud/internal/checkpoint"
)

const MaxWarmCleanupHops = 32
const MaxWarmCleanupBytes = 64 << 10

// WarmCleanup grants no data access. Consumers must independently verify every
// hop against durable checkpoint ownership and the current live target.
type WarmCleanup struct {
	Version int              `json:"version"`
	Command Command          `json:"command"`
	Target  Runtime          `json:"target"`
	Chain   []WarmCleanupHop `json:"chain"`
}
type WarmCleanupHop struct {
	RetiredAttempts []checkpoint.UnlaunchedResumeRetirement `json:"retired_attempts,omitempty"`
	Source          Runtime                                 `json:"source"`
	Target          Runtime                                 `json:"target"`
	CheckpointID    string                                  `json:"checkpoint_id"`
	ManifestSHA256  string                                  `json:"manifest_sha256"`
}

func (w WarmCleanup) Validate() error {
	if w.Version != 1 || w.Command.Validate() != nil || len(w.Chain) < 1 || len(w.Chain) > MaxWarmCleanupHops {
		return ErrInvalid
	}
	previous := w.Command.Runtime
	seen := map[string]bool{previous.StartOperationID: true}
	checkpoints := map[string]bool{}
	assignments := map[string]bool{previous.AssignmentID: true}
	for _, h := range w.Chain {
		test := w.Command
		test.Runtime = h.Target
		if test.Validate() != nil || h.Source != previous || !idPattern.MatchString(h.CheckpointID) || !digestPattern.MatchString(h.ManifestSHA256) || checkpoints[h.CheckpointID] || seen[h.Target.StartOperationID] {
			return ErrInvalid
		}
		a, b := h.Source, h.Target
		if a.ProjectID != b.ProjectID || a.MachineID != b.MachineID || a.NodeID != b.NodeID || a.NodeGenerationSHA256 != b.NodeGenerationSHA256 || a.GuestBootID != b.GuestBootID || a.AgentEpoch != b.AgentEpoch || b.MachineGeneration <= a.MachineGeneration || b.MachineGeneration-a.MachineGeneration != int64(len(h.RetiredAttempts))+1 || b.AssignmentEpoch != 1 || a.AssignmentID == b.AssignmentID || a.StartCommandSHA256 == b.StartCommandSHA256 {
			return ErrInvalid
		}
		if len(h.RetiredAttempts) > checkpoint.MaxRetiredResumeAttempts || assignments[b.AssignmentID] {
			return ErrInvalid
		}
		predecessor := ""
		for i, retired := range h.RetiredAttempts {
			identity := retired.Resume
			runtime := a
			runtime.StartOperationID = identity.OperationID
			runtime.StartCommandSHA256 = identity.CommandSHA256
			runtime.AssignmentID = identity.AssignmentID
			runtime.AssignmentEpoch = identity.AssignmentEpoch
			runtime.MachineGeneration = identity.MachineGeneration
			runtime.NodeGenerationSHA256 = identity.NodeGenerationSHA256
			test.Runtime = runtime
			if retired.Version != 1 || retired.ManifestSHA256 != h.ManifestSHA256 || !digestPattern.MatchString(retired.ReceiptSHA256) || !digestPattern.MatchString(retired.QuarantineSHA256) || retired.RetainedDiskMiB < 0 || retired.RetainedDiskMiB > 1<<40 || retired.RetiredAt.IsZero() || test.Validate() != nil || identity.MachineGeneration != a.MachineGeneration+int64(i)+1 || identity.AssignmentEpoch != 1 || identity.NodeGenerationSHA256 != a.NodeGenerationSHA256 || identity.PreviousRetirementSHA256 != predecessor || seen[identity.OperationID] || assignments[identity.AssignmentID] || identity.OperationID == b.StartOperationID || identity.AssignmentID == b.AssignmentID {
				return ErrInvalid
			}
			seen[identity.OperationID] = true
			assignments[identity.AssignmentID] = true
			predecessor = retired.SHA256()
		}
		assignments[b.AssignmentID] = true
		seen[b.StartOperationID] = true
		checkpoints[h.CheckpointID] = true
		previous = b
	}
	if previous != w.Target {
		return ErrInvalid
	}
	raw, e := json.Marshal(w)
	if e != nil || len(raw) > MaxWarmCleanupBytes {
		return ErrInvalid
	}
	return nil
}
func (w WarmCleanup) SHA256() (string, error) {
	if e := w.Validate(); e != nil {
		return "", e
	}
	raw, _ := json.Marshal(w)
	sum := sha256.Sum256(append([]byte("agents-cloud/file-stream-warm-cleanup/v1\x00"), raw...))
	return hex.EncodeToString(sum[:]), nil
}
