package hostruntime

import (
	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"time"
)

// CheckpointResumeRetirementCommand binds an exact claimed attempt. It does not
// authorize a process exit, deletion, or ordinary resume of that attempt.
type CheckpointResumeRetirementCommand struct {
	HistoricalHelperSHA256     string               `json:"historical_helper_sha256"`
	HistoricalProvenanceSHA256 string               `json:"historical_provenance_sha256"`
	Version                    int                  `json:"version"`
	OperationID                string               `json:"operation_id"`
	Resume                     ResumeCommand        `json:"resume"`
	ExpectedOwnership          checkpoint.Ownership `json:"expected_ownership"`
	IssuedAt                   time.Time            `json:"issued_at"`
}

func (c CheckpointResumeRetirementCommand) Valid() bool {
	o := c.ExpectedOwnership
	s := c.Resume.Manifest.Source
	return digestPattern.MatchString(c.HistoricalHelperSHA256) && digestPattern.MatchString(c.HistoricalProvenanceSHA256) && c.Version == 1 && operationPattern.MatchString(c.OperationID) && c.OperationID != c.Resume.Identity.OperationID && c.OperationID != s.StartOperationID && c.OperationID != s.SuspendOperationID && c.OperationID != s.DiskOwnerOperationID && c.Resume.Valid() && o.ValidFor(c.Resume.Manifest) && o.Phase == "resume_claimed" && o.Resume != nil && *o.Resume == c.Resume.ResumeIdentity() && o.Runtime == nil && o.ResumeExit == nil && len(o.RetiredAttempts) < checkpoint.MaxRetiredResumeAttempts && checkpointTime(c.IssuedAt) && !c.IssuedAt.Before(c.Resume.IssuedAt) && checkpointPrelaunchBounded(c)
}
func (c CheckpointResumeRetirementCommand) SHA256() string {
	if !c.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-resume-retirement-command/v1", c)
}
func (c CheckpointResumeRetirementCommand) FenceSHA256() string {
	if !c.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-resume-retirement-fence/v1", c)
}

// Preparation is read-only inventory under live exclusive locks. Its deadline
// belongs to the helper session, not the HTTP handler context after delivery.
type CheckpointResumeRetirementPreparationRequest struct {
	Version   int                               `json:"version"`
	Command   CheckpointResumeRetirementCommand `json:"command"`
	IssuedAt  time.Time                         `json:"issued_at"`
	ExpiresAt time.Time                         `json:"expires_at"`
}

func (q CheckpointResumeRetirementPreparationRequest) Valid() bool {
	return q.Version == 1 && q.Command.Valid() && checkpointTime(q.IssuedAt) && checkpointTime(q.ExpiresAt) && !q.IssuedAt.Before(q.Command.IssuedAt) && q.ExpiresAt.After(q.IssuedAt) && q.ExpiresAt.Sub(q.IssuedAt) <= 10*time.Minute
}
func (q CheckpointResumeRetirementPreparationRequest) ValidAt(t time.Time) bool {
	return q.Valid() && !t.Before(q.IssuedAt) && t.Before(q.ExpiresAt)
}
func (q CheckpointResumeRetirementPreparationRequest) SHA256() string {
	if !q.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-resume-retirement-prepare/v1", q)
}

type CheckpointResumeRetirementPreparation struct {
	ExistingResultSHA256 string    `json:"existing_result_sha256,omitempty"`
	Version              int       `json:"version"`
	CommandSHA256        string    `json:"command_sha256"`
	RequestSHA256        string    `json:"request_sha256"`
	SessionID            string    `json:"session_id"`
	InventorySHA256      string    `json:"inventory_sha256"`
	PreparedAt           time.Time `json:"prepared_at"`
	ExpiresAt            time.Time `json:"expires_at"`
}

func (p CheckpointResumeRetirementPreparation) ValidFor(c CheckpointResumeRetirementCommand) bool {
	return (p.ExistingResultSHA256 == "" || digestPattern.MatchString(p.ExistingResultSHA256)) && p.Version == 1 && c.Valid() && p.CommandSHA256 == c.SHA256() && digestPattern.MatchString(p.RequestSHA256) && operationPattern.MatchString(p.SessionID) && digestPattern.MatchString(p.InventorySHA256) && checkpointTime(p.PreparedAt) && checkpointTime(p.ExpiresAt) && !p.PreparedAt.Before(c.IssuedAt) && p.ExpiresAt.After(p.PreparedAt) && p.ExpiresAt.Sub(p.PreparedAt) <= 10*time.Minute
}

type CheckpointResumeRetirementExecution struct {
	Command     CheckpointResumeRetirementCommand     `json:"command"`
	Preparation CheckpointResumeRetirementPreparation `json:"preparation"`
}

func (e CheckpointResumeRetirementExecution) Valid() bool { return e.Preparation.ValidFor(e.Command) }
func (e CheckpointResumeRetirementExecution) SHA256() string {
	if !e.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-resume-retirement-execution/v1", e)
}

// Result references preserved staging and never invents an ExitProof. The
// derived store history references this result's hash, avoiding recursive hashes.
type CheckpointResumeRetirementResult struct {
	Version          int                                   `json:"version"`
	Command          CheckpointResumeRetirementCommand     `json:"command"`
	FenceSHA256      string                                `json:"fence_sha256"`
	Preparation      CheckpointResumeRetirementPreparation `json:"preparation"`
	QuarantineSHA256 string                                `json:"quarantine_sha256"`
	RetainedDiskMiB  int64                                 `json:"retained_disk_mib"`
	CompletedAt      time.Time                             `json:"completed_at"`
}

func (r CheckpointResumeRetirementResult) ValidFor(c CheckpointResumeRetirementCommand) bool {
	return c.Valid() && r.Version == 1 && r.Command.SHA256() == c.SHA256() && r.FenceSHA256 == c.FenceSHA256() && r.Preparation.ValidFor(c) && digestPattern.MatchString(r.QuarantineSHA256) && r.QuarantineSHA256 == r.Preparation.InventorySHA256 && r.RetainedDiskMiB >= 0 && r.RetainedDiskMiB <= c.Resume.Manifest.Resources.MemoryMiB+c.Resume.Manifest.Resources.DiskMiB+64 && checkpointTime(r.CompletedAt) && !r.CompletedAt.Before(r.Preparation.PreparedAt) && r.CompletedAt.Before(r.Preparation.ExpiresAt) && checkpointPrelaunchBounded(r)
}
func (r CheckpointResumeRetirementResult) SHA256() string {
	if !r.ValidFor(r.Command) {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-resume-retirement-result/v1", r)
}
func (r CheckpointResumeRetirementResult) StoreRetirement() checkpoint.UnlaunchedResumeRetirement {
	if !r.ValidFor(r.Command) {
		return checkpoint.UnlaunchedResumeRetirement{}
	}
	return checkpoint.UnlaunchedResumeRetirement{Version: 1, Resume: r.Command.Resume.ResumeIdentity(), ManifestSHA256: r.Command.Resume.ManifestSHA256, ReceiptSHA256: r.SHA256(), QuarantineSHA256: r.QuarantineSHA256, RetainedDiskMiB: r.RetainedDiskMiB, RetiredAt: r.CompletedAt}
}
