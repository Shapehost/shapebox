package hostruntime

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"time"
)

// TransitionCleanupEdge preserves the actual typed terminal owner. A graceful
// or service exit is verified through its protected local exit receipt; a
// never-launched attempt additionally requires exact quarantine disposal.
type TransitionCleanupEdge struct {
	Ambiguous         *TransitionAmbiguousResult         `json:"ambiguous,omitempty"`
	AmbiguousDisposal *TransitionAmbiguousDisposalResult `json:"ambiguous_disposal,omitempty"`
	Resume            TransitionResumeCommand            `json:"resume"`
	Ownership         checkpoint.TransitionOwnership     `json:"ownership"`
	Terminal          *TransitionTerminalResult          `json:"terminal,omitempty"`
	Disposal          *TransitionDisposalResult          `json:"disposal,omitempty"`
}

func (e TransitionCleanupEdge) Valid() bool {
	r, o := e.Resume, e.Ownership
	if !r.Valid() || !o.ValidFor(r.Manifest) || o.Resume != r.validResumeIdentity() || o.Transition != r.Proof || checkpoint.OwnershipSHA256(o.PriorOwnership) != checkpoint.OwnershipSHA256(r.PriorOwnership) {
		return false
	}
	if o.Phase != "transition_exited" && o.Phase != "transition_quarantined" && o.Phase != "transition_ambiguous_quarantined" && o.Phase != "transition_retired" {
		return false
	}

	if o.AmbiguousRetirement != nil {
		return e.Terminal == nil && e.Disposal == nil && e.Ambiguous != nil && e.Ambiguous.ValidFor(e.Ambiguous.Command) && e.Ambiguous.Command.Execution.Request.Command.SHA256() == r.SHA256() && e.Ambiguous.StoreRetirement() == *o.AmbiguousRetirement && e.AmbiguousDisposal != nil && e.AmbiguousDisposal.ValidFor(e.AmbiguousDisposal.Command) && e.AmbiguousDisposal.Command.Retirement.SHA256() == e.Ambiguous.SHA256()
	}
	if e.Ambiguous != nil || e.AmbiguousDisposal != nil {
		return false
	}
	if o.UnlaunchedRetirement != nil {
		return e.Terminal != nil && e.Terminal.ValidFor(e.Terminal.Command) && e.Terminal.Command.Resume.SHA256() == r.SHA256() && e.Terminal.StoreRetirement() == *o.UnlaunchedRetirement && e.Disposal != nil && e.Disposal.ValidFor(e.Disposal.Command) && e.Disposal.Command.Retirement.SHA256() == e.Terminal.SHA256()
	}
	if o.ResumeExit == nil || e.Disposal != nil {
		return false
	}
	if e.Terminal != nil {
		return e.Terminal.ValidFor(e.Terminal.Command) && e.Terminal.Command.Resume.SHA256() == r.SHA256() && e.Terminal.Exit != nil && *e.Terminal.Exit == *o.ResumeExit
	}
	return true
}

type TransitionCleanupCommand struct {
	Version              int                                            `json:"version"`
	OperationID          string                                         `json:"operation_id"`
	NodeGenerationSHA256 string                                         `json:"node_generation_sha256"`
	MachineID            string                                         `json:"machine_id"`
	NodeID               string                                         `json:"node_id"`
	StartOperationID     string                                         `json:"start_operation_id"`
	StartCommandSHA256   string                                         `json:"start_command_sha256"`
	DiskOwnerOperationID string                                         `json:"disk_owner_operation_id"`
	ProfileSHA256        string                                         `json:"profile_sha256"`
	Checkpoints          []CheckpointPin                                `json:"checkpoints"`
	Transitions          []TransitionCleanupEdge                        `json:"transitions"`
	ResumeDisposals      []checkpoint.ResumeRetirementDisposalReference `json:"resume_disposals"`
	IssuedAt             time.Time                                      `json:"issued_at"`
}

func (c TransitionCleanupCommand) Valid() bool {
	if c.Version != 1 || !operationPattern.MatchString(c.OperationID) || !operationPattern.MatchString(c.MachineID) || !operationPattern.MatchString(c.StartOperationID) || !operationPattern.MatchString(c.DiskOwnerOperationID) || c.OperationID == c.StartOperationID || c.OperationID == c.DiskOwnerOperationID || !digestPattern.MatchString(c.NodeGenerationSHA256) || !digestPattern.MatchString(c.StartCommandSHA256) || !digestPattern.MatchString(c.ProfileSHA256) || len(c.NodeID) == 0 || len(c.NodeID) > 128 || len(c.Checkpoints) == 0 || len(c.Checkpoints) > 1024 || len(c.Transitions) == 0 || len(c.Transitions) > len(c.Checkpoints) || !checkpointTime(c.IssuedAt) || !transitionCleanupBounded(c) {
		return false
	}
	pins := map[string]string{}
	for i, p := range c.Checkpoints {
		if !operationPattern.MatchString(p.CheckpointID) || !digestPattern.MatchString(p.ManifestSHA256) || (i > 0 && c.Checkpoints[i-1].CheckpointID >= p.CheckpointID) {
			return false
		}
		pins[p.CheckpointID] = p.ManifestSHA256
	}
	seen := map[string]bool{}
	for _, edge := range c.Transitions {
		if !edge.Valid() {
			return false
		}
		r := edge.Resume
		s := r.Manifest.Source
		if seen[r.Identity.OperationID] || !transitionOperationDistinct(c.OperationID, r, edge.Ownership) || pins[r.Manifest.CheckpointID] != r.ManifestSHA256 || s.MachineID != c.MachineID || s.NodeID != c.NodeID || s.DiskOwnerOperationID != c.DiskOwnerOperationID || r.ProfileSHA256 != c.ProfileSHA256 || c.IssuedAt.Before(r.IssuedAt) {
			return false
		}
		if edge.Ownership.ResumeExit != nil && c.IssuedAt.Before(edge.Ownership.ResumeExit.ExitedAt) {
			return false
		}
		if edge.Disposal != nil && (c.IssuedAt.Before(edge.Disposal.CompletedAt) || c.OperationID == edge.Disposal.Command.OperationID) {
			return false
		}
		if edge.AmbiguousDisposal != nil && (c.IssuedAt.Before(edge.AmbiguousDisposal.CompletedAt) || c.OperationID == edge.AmbiguousDisposal.Command.OperationID) {
			return false
		}
		seen[r.Identity.OperationID] = true
	}
	refs := map[string]bool{}
	for _, r := range c.ResumeDisposals {
		if !r.Valid() || refs[r.OperationID] || r.OperationID == c.OperationID || r.OperationID == c.StartOperationID || r.OperationID == c.DiskOwnerOperationID || c.IssuedAt.Before(r.DisposedAt) {
			return false
		}
		refs[r.OperationID] = true
	}
	return true
}
func (c TransitionCleanupCommand) SHA256() string {
	if !c.Valid() {
		return ""
	}
	return transitionCleanupHash("agents-cloud/checkpoint-transition-cleanup-command/v1", c)
}

type TransitionCleanupResult struct {
	Version          int                      `json:"version"`
	Command          TransitionCleanupCommand `json:"command"`
	Deleted          DeleteReceipt            `json:"deleted"`
	ArtifactsRemoved bool                     `json:"artifacts_removed"`
	CompletedAt      time.Time                `json:"completed_at"`
}

func (r TransitionCleanupResult) ValidFor(c TransitionCleanupCommand) bool {
	return c.Valid() && r.Version == 1 && r.Command.SHA256() == c.SHA256() && r.Deleted.Valid() && r.Deleted.OriginalOperationID == c.StartOperationID && r.Deleted.CommandSHA256 == c.StartCommandSHA256 && r.Deleted.DeleteOperationID == c.OperationID && r.Deleted.ProfileSHA256 == c.ProfileSHA256 && r.ArtifactsRemoved && checkpointTime(r.CompletedAt) && checkpointTime(r.Deleted.DeletedAt) && !r.CompletedAt.Before(r.Deleted.DeletedAt) && !r.Deleted.DeletedAt.Before(c.IssuedAt)
}

// TransitionCleanupMaxBytes bounds the complete typed lineage, including nested
// terminal and physical-disposal receipts. It does not change prelaunch limits.
// Transport adapters must allow this payload plus their bounded grant envelope.
const TransitionCleanupMaxBytes = 256 << 10

func transitionCleanupBounded(v any) bool {
	b, err := json.Marshal(v)
	return err == nil && len(b) <= TransitionCleanupMaxBytes
}
func transitionCleanupHash(domain string, v any) string {
	b, err := json.Marshal(v)
	if err != nil || len(b) > TransitionCleanupMaxBytes {
		return ""
	}
	sum := sha256.Sum256(append([]byte(domain+"\x00"), b...))
	return hex.EncodeToString(sum[:])
}
