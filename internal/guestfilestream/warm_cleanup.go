package guestfilestream

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
	Source         Runtime `json:"source"`
	Target         Runtime `json:"target"`
	CheckpointID   string  `json:"checkpoint_id"`
	ManifestSHA256 string  `json:"manifest_sha256"`
}

func (w WarmCleanup) Validate() error {
	if w.Version != 1 || w.Command.Validate() != nil || len(w.Chain) < 1 || len(w.Chain) > MaxWarmCleanupHops {
		return ErrInvalid
	}
	previous := w.Command.Runtime
	seen := map[string]bool{previous.StartOperationID: true}
	checkpoints := map[string]bool{}
	for _, h := range w.Chain {
		test := w.Command
		test.Runtime = h.Target
		if test.Validate() != nil || h.Source != previous || !idPattern.MatchString(h.CheckpointID) || !digestPattern.MatchString(h.ManifestSHA256) || checkpoints[h.CheckpointID] || seen[h.Target.StartOperationID] {
			return ErrInvalid
		}
		a, b := h.Source, h.Target
		if a.ProjectID != b.ProjectID || a.MachineID != b.MachineID || a.NodeID != b.NodeID || a.NodeGenerationSHA256 != b.NodeGenerationSHA256 || a.GuestBootID != b.GuestBootID || a.AgentEpoch != b.AgentEpoch || b.MachineGeneration <= a.MachineGeneration || b.MachineGeneration-a.MachineGeneration != 1 || b.AssignmentEpoch != 1 || a.AssignmentID == b.AssignmentID || a.StartCommandSHA256 == b.StartCommandSHA256 {
			return ErrInvalid
		}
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
