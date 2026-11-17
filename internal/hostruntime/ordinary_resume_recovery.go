package hostruntime

import (
	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"time"
)

// OrdinaryResumeRecoveryGrantDrain is specific to the ordinary resume issuer's
// 30-second grants plus five seconds of allowed clock skew. The control plane
// fixes this interval when fencing issuance; it is not evidence of process death.
const OrdinaryResumeRecoveryGrantDrain = 35 * time.Second

// OrdinaryResumeRecoveryCommand selects a launched ordinary V1 resume whose
// completion was never acknowledged. All supplied records are comparison inputs:
// the helper must independently read protected records and prove current absence.
// It never authorizes adoption, signaling, another launch, or a success receipt.
type OrdinaryResumeRecoveryCommand struct {
	Version                    int                  `json:"version"`
	OperationID                string               `json:"operation_id"`
	Resume                     ResumeCommand        `json:"resume"`
	ExpectedOwnership          checkpoint.Ownership `json:"expected_ownership"`
	Prepared                   PersistentOwnership  `json:"prepared"`
	Launched                   LaunchedOwnership    `json:"launched"`
	HistoricalHelperSHA256     string               `json:"historical_helper_sha256"`
	HistoricalProvenanceSHA256 string               `json:"historical_provenance_sha256"`
	RecoveryHelperSHA256       string               `json:"recovery_helper_sha256"`
	IssuedAt                   time.Time            `json:"issued_at"`
	NotBefore                  time.Time            `json:"not_before"`
}

func (c OrdinaryResumeRecoveryCommand) Valid() bool {
	r, o, p, l := c.Resume, c.ExpectedOwnership, c.Prepared, c.Launched
	s := r.Manifest.Source
	if c.Version != 1 || !operationPattern.MatchString(c.OperationID) || r.Version != 1 || !r.Valid() || !digestPattern.MatchString(r.MachineCommandSHA256) || !o.ValidFor(r.Manifest) || o.Version != 1 || o.Phase != "resume_claimed" || o.Resume == nil || *o.Resume != r.ResumeIdentity() || o.Runtime != nil || o.ResumeExit != nil || len(o.RetiredAttempts) != 0 || p.Validate() != nil || l.Validate(p) != nil || !digestPattern.MatchString(c.HistoricalHelperSHA256) || !digestPattern.MatchString(c.HistoricalProvenanceSHA256) || !digestPattern.MatchString(c.RecoveryHelperSHA256) || !checkpointTime(c.IssuedAt) || c.IssuedAt.Before(l.LaunchedAt) || !checkpointTime(c.NotBefore) || !c.NotBefore.Equal(c.IssuedAt.Add(OrdinaryResumeRecoveryGrantDrain)) || !checkpointPrelaunchBounded(c) {
		return false
	}
	for _, id := range []string{r.Identity.OperationID, s.StartOperationID, s.SuspendOperationID, s.DiskOwnerOperationID} {
		if c.OperationID == id {
			return false
		}
	}
	return p.RootSize == r.Manifest.Artifacts.Root.Bytes && p.DataSize == r.Manifest.Artifacts.Data.Bytes && p.OperationID == r.Identity.OperationID && p.CommandSHA256 == r.SHA256() && p.ProfileSHA256 == r.ProfileSHA256 && p.RuntimeProfileSHA256 == r.Manifest.Resources.SHA256() && p.BootID == r.CurrentCompatibility.HostBootID && p.NetworkMode == s.NetworkMode && !p.PreparedAtUTC.Before(r.IssuedAt) && p.Helper.PID != l.Process.PID
}
func (c OrdinaryResumeRecoveryCommand) SHA256() string {
	if !c.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/ordinary-resume-recovery-command/v1", c)
}
func (c OrdinaryResumeRecoveryCommand) FenceSHA256() string {
	if !c.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/ordinary-resume-recovery-fence/v1", c)
}

// OrdinaryResumeRecoveryExecutor describes the distinct recovery process. It is
// never substituted into the historical source's qualification or runtime record.
type OrdinaryResumeRecoveryExecutor struct {
	Version      int             `json:"version"`
	HostBootID   string          `json:"host_boot_id"`
	Process      ProcessIdentity `json:"process"`
	Executable   ObjectIdentity  `json:"executable"`
	HelperSHA256 string          `json:"helper_sha256"`
	ObservedAt   time.Time       `json:"observed_at"`
}

func (e OrdinaryResumeRecoveryExecutor) ValidFor(c OrdinaryResumeRecoveryCommand) bool {
	return c.Valid() && e.Version == 1 && e.HostBootID == c.Prepared.BootID && e.Process.Valid() && e.Executable.Valid() && e.HelperSHA256 == c.RecoveryHelperSHA256 && e.Process.PID != c.Prepared.Helper.PID && e.Process.PID != c.Launched.Process.PID && checkpointTime(e.ObservedAt) && !e.ObservedAt.Before(c.NotBefore)
}

type OrdinaryResumeRecoveryPreparationRequest struct {
	Version   int                           `json:"version"`
	Command   OrdinaryResumeRecoveryCommand `json:"command"`
	IssuedAt  time.Time                     `json:"issued_at"`
	ExpiresAt time.Time                     `json:"expires_at"`
}

func (q OrdinaryResumeRecoveryPreparationRequest) Valid() bool {
	return q.Version == 1 && q.Command.Valid() && checkpointTime(q.IssuedAt) && !q.IssuedAt.Before(q.Command.NotBefore) && checkpointTime(q.ExpiresAt) && q.ExpiresAt.After(q.IssuedAt) && q.ExpiresAt.Sub(q.IssuedAt) <= 5*time.Minute && checkpointPrelaunchBounded(q)
}
func (q OrdinaryResumeRecoveryPreparationRequest) ValidAt(now time.Time) bool {
	return q.Valid() && !now.Before(q.IssuedAt) && now.Before(q.ExpiresAt)
}
func (q OrdinaryResumeRecoveryPreparationRequest) SHA256() string {
	if !q.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/ordinary-resume-recovery-preparation-request/v1", q)
}

type OrdinaryResumeRecoveryPreparation struct {
	Version              int                            `json:"version"`
	CommandSHA256        string                         `json:"command_sha256"`
	RequestSHA256        string                         `json:"request_sha256"`
	SessionID            string                         `json:"session_id"`
	InventorySHA256      string                         `json:"inventory_sha256"`
	SourceEvidenceSHA256 string                         `json:"source_evidence_sha256"`
	Executor             OrdinaryResumeRecoveryExecutor `json:"executor"`
	PreparedAt           time.Time                      `json:"prepared_at"`
	ExpiresAt            time.Time                      `json:"expires_at"`
}

func (p OrdinaryResumeRecoveryPreparation) ValidFor(c OrdinaryResumeRecoveryCommand) bool {
	return c.Valid() && p.Version == 1 && p.CommandSHA256 == c.SHA256() && digestPattern.MatchString(p.RequestSHA256) && operationPattern.MatchString(p.SessionID) && digestPattern.MatchString(p.InventorySHA256) && digestPattern.MatchString(p.SourceEvidenceSHA256) && p.Executor.ValidFor(c) && checkpointTime(p.PreparedAt) && !p.PreparedAt.Before(p.Executor.ObservedAt) && checkpointTime(p.ExpiresAt) && p.ExpiresAt.After(p.PreparedAt) && p.ExpiresAt.Sub(p.PreparedAt) <= 5*time.Minute && checkpointPrelaunchBounded(p)
}

type OrdinaryResumeRecoveryExecution struct {
	Command     OrdinaryResumeRecoveryCommand     `json:"command"`
	Preparation OrdinaryResumeRecoveryPreparation `json:"preparation"`
}

func (e OrdinaryResumeRecoveryExecution) Valid() bool {
	return e.Command.Valid() && e.Preparation.ValidFor(e.Command) && checkpointPrelaunchBounded(e)
}
func (e OrdinaryResumeRecoveryExecution) SHA256() string {
	if !e.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/ordinary-resume-recovery-execution/v1", e)
}

type OrdinaryResumeRecoveryResult struct {
	Version                 int                               `json:"version"`
	Command                 OrdinaryResumeRecoveryCommand     `json:"command"`
	Preparation             OrdinaryResumeRecoveryPreparation `json:"preparation"`
	ExecutionSHA256         string                            `json:"execution_sha256"`
	FenceSHA256             string                            `json:"fence_sha256"`
	ProcessInventorySHA256  string                            `json:"process_inventory_sha256"`
	ResourceInventorySHA256 string                            `json:"resource_inventory_sha256"`
	OriginalExecutorsAbsent bool                              `json:"original_executors_absent"`
	ResourcesDrained        bool                              `json:"resources_drained"`
	PayloadPreserved        bool                              `json:"payload_preserved"`
	CompletedAt             time.Time                         `json:"completed_at"`
}

func (r OrdinaryResumeRecoveryResult) ValidFor(c OrdinaryResumeRecoveryCommand) bool {
	e := OrdinaryResumeRecoveryExecution{Command: c, Preparation: r.Preparation}
	return c.Valid() && r.Version == 1 && r.Command.SHA256() == c.SHA256() && e.Valid() && r.ExecutionSHA256 == e.SHA256() && r.FenceSHA256 == c.FenceSHA256() && digestPattern.MatchString(r.ProcessInventorySHA256) && digestPattern.MatchString(r.ResourceInventorySHA256) && r.OriginalExecutorsAbsent && r.ResourcesDrained && r.PayloadPreserved && checkpointTime(r.CompletedAt) && !r.CompletedAt.Before(r.Preparation.PreparedAt) && r.CompletedAt.Before(r.Preparation.ExpiresAt) && checkpointPrelaunchBounded(r)
}
func (r OrdinaryResumeRecoveryResult) SHA256() string {
	if !r.ValidFor(r.Command) {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/ordinary-resume-recovery-result/v1", r)
}
func (e OrdinaryResumeRecoveryExecution) AcceptsResult(r OrdinaryResumeRecoveryResult) bool {
	return e.Valid() && r.ValidFor(e.Command) && r.Preparation == e.Preparation && r.ExecutionSHA256 == e.SHA256()
}
