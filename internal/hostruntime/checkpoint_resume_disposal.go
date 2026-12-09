package hostruntime

import (
	"github.com/shapehost/shapebox/internal/checkpoint"
	"time"
)

// CheckpointResumeDisposalCommand only disposes the quarantined copy from one
// exact terminal retirement; it cannot remove source or checkpoint artifacts.
type CheckpointResumeDisposalCommand struct {
	Version     int                              `json:"version"`
	OperationID string                           `json:"operation_id"`
	Retirement  CheckpointResumeRetirementResult `json:"retirement"`
	IssuedAt    time.Time                        `json:"issued_at"`
}

func (c CheckpointResumeDisposalCommand) Valid() bool {
	r := c.Retirement
	for _, old := range r.Command.ExpectedOwnership.RetiredAttempts {
		if c.OperationID == old.Resume.OperationID {
			return false
		}
	}
	s := r.Command.Resume.Manifest.Source
	return c.Version == 1 && operationPattern.MatchString(c.OperationID) && c.OperationID != r.Command.OperationID && c.OperationID != r.Command.Resume.Identity.OperationID && c.OperationID != s.StartOperationID && c.OperationID != s.SuspendOperationID && c.OperationID != s.DiskOwnerOperationID && r.ValidFor(r.Command) && checkpointTime(c.IssuedAt) && !c.IssuedAt.Before(r.CompletedAt) && checkpointPrelaunchBounded(c)
}
func (c CheckpointResumeDisposalCommand) SHA256() string {
	if !c.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-resume-disposal-command/v1", c)
}
func (c CheckpointResumeDisposalCommand) CopyBudgetMiB() int64 {
	if !c.Valid() {
		return 0
	}
	r := c.Retirement.Command.Resume.Manifest.Resources
	return r.MemoryMiB + r.DiskMiB + 64
}

type CheckpointResumeDisposalPreparationRequest struct {
	Version   int                             `json:"version"`
	Command   CheckpointResumeDisposalCommand `json:"command"`
	IssuedAt  time.Time                       `json:"issued_at"`
	ExpiresAt time.Time                       `json:"expires_at"`
}

func (q CheckpointResumeDisposalPreparationRequest) Valid() bool {
	return q.Version == 1 && q.Command.Valid() && checkpointTime(q.IssuedAt) && checkpointTime(q.ExpiresAt) && !q.IssuedAt.Before(q.Command.IssuedAt) && q.ExpiresAt.After(q.IssuedAt) && q.ExpiresAt.Sub(q.IssuedAt) <= 10*time.Minute
}
func (q CheckpointResumeDisposalPreparationRequest) ValidAt(t time.Time) bool {
	return q.Valid() && !t.Before(q.IssuedAt) && t.Before(q.ExpiresAt)
}
func (q CheckpointResumeDisposalPreparationRequest) SHA256() string {
	if !q.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-resume-disposal-prepare/v1", q)
}

type CheckpointResumeDisposalPreparation struct {
	Version              int       `json:"version"`
	CommandSHA256        string    `json:"command_sha256"`
	RequestSHA256        string    `json:"request_sha256"`
	SessionID            string    `json:"session_id"`
	InventorySHA256      string    `json:"inventory_sha256"`
	ExistingResultSHA256 string    `json:"existing_result_sha256,omitempty"`
	PreparedAt           time.Time `json:"prepared_at"`
	ExpiresAt            time.Time `json:"expires_at"`
}

func (p CheckpointResumeDisposalPreparation) ValidFor(c CheckpointResumeDisposalCommand) bool {
	return p.Version == 1 && c.Valid() && p.CommandSHA256 == c.SHA256() && digestPattern.MatchString(p.RequestSHA256) && operationPattern.MatchString(p.SessionID) && digestPattern.MatchString(p.InventorySHA256) && (p.ExistingResultSHA256 == "" || digestPattern.MatchString(p.ExistingResultSHA256)) && checkpointTime(p.PreparedAt) && checkpointTime(p.ExpiresAt) && !p.PreparedAt.Before(c.IssuedAt) && p.ExpiresAt.After(p.PreparedAt) && p.ExpiresAt.Sub(p.PreparedAt) <= 10*time.Minute
}

type CheckpointResumeDisposalExecution struct {
	Command     CheckpointResumeDisposalCommand     `json:"command"`
	Preparation CheckpointResumeDisposalPreparation `json:"preparation"`
}

func (e CheckpointResumeDisposalExecution) Valid() bool { return e.Preparation.ValidFor(e.Command) }
func (e CheckpointResumeDisposalExecution) SHA256() string {
	if !e.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-resume-disposal-execution/v1", e)
}

type CheckpointResumeDisposalResult struct {
	Version             int                                 `json:"version"`
	Command             CheckpointResumeDisposalCommand     `json:"command"`
	Preparation         CheckpointResumeDisposalPreparation `json:"preparation"`
	QuarantineSHA256    string                              `json:"quarantine_sha256"`
	ObjectsRemoved      bool                                `json:"objects_removed"`
	ReleasedCopyDiskMiB int64                               `json:"released_copy_disk_mib"`
	CompletedAt         time.Time                           `json:"completed_at"`
}

func (r CheckpointResumeDisposalResult) ValidFor(c CheckpointResumeDisposalCommand) bool {
	return r.Version == 1 && c.Valid() && r.Command.SHA256() == c.SHA256() && r.Preparation.ValidFor(c) && r.QuarantineSHA256 == c.Retirement.QuarantineSHA256 && r.ObjectsRemoved && r.ReleasedCopyDiskMiB == c.CopyBudgetMiB() && checkpointTime(r.CompletedAt) && !r.CompletedAt.Before(r.Preparation.PreparedAt) && r.CompletedAt.Before(r.Preparation.ExpiresAt) && checkpointPrelaunchBounded(r)
}
func (r CheckpointResumeDisposalResult) SHA256() string {
	if !r.ValidFor(r.Command) {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-resume-disposal-result/v1", r)
}

func (r CheckpointResumeDisposalResult) StoreDisposal() checkpoint.ResumeRetirementDisposalReference {
	if !r.ValidFor(r.Command) {
		return checkpoint.ResumeRetirementDisposalReference{}
	}
	return checkpoint.ResumeRetirementDisposalReference{Version: 1, OperationID: r.Command.OperationID, RetirementSHA256: r.Command.Retirement.StoreRetirement().SHA256(), ReceiptSHA256: r.SHA256(), DisposedAt: r.CompletedAt}
}

// AcceptsResult binds fresh completion to the current preparation, or explicit
// repair to an already-published immutable receipt digest.
func (e CheckpointResumeDisposalExecution) AcceptsResult(r CheckpointResumeDisposalResult) bool {
	if !e.Valid() || !r.ValidFor(e.Command) {
		return false
	}
	if e.Preparation.ExistingResultSHA256 != "" {
		return r.SHA256() == e.Preparation.ExistingResultSHA256
	}
	return r.Preparation == e.Preparation
}
