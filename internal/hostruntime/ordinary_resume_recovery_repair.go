package hostruntime

import "time"

// OrdinaryResumeRecoveryRepairCommand is fresh operator authority for one repair
// generation. It preserves the original command and names the exact previously
// authorized execution; neither reference is evidence that execution completed.
type OrdinaryResumeRecoveryRepairCommand struct {
	Sequence             int                           `json:"sequence"`
	Version              int                           `json:"version"`
	RepairID             string                        `json:"repair_id"`
	Command              OrdinaryResumeRecoveryCommand `json:"command"`
	PriorExecutionSHA256 string                        `json:"prior_execution_sha256"`
	PriorRepairID        string                        `json:"prior_repair_id,omitempty"`
	IssuedAt             time.Time                     `json:"issued_at"`
	NotBefore            time.Time                     `json:"not_before"`
}

func (c OrdinaryResumeRecoveryRepairCommand) Valid() bool {
	return c.Version == 1 && c.Sequence >= 1 && c.Sequence <= 16 && (c.Sequence == 1) == (c.PriorRepairID == "") && operationPattern.MatchString(c.RepairID) && c.Command.Valid() && c.RepairID != c.Command.OperationID && digestPattern.MatchString(c.PriorExecutionSHA256) && (c.PriorRepairID == "" || operationPattern.MatchString(c.PriorRepairID) && c.PriorRepairID != c.RepairID && c.PriorRepairID != c.Command.OperationID) && checkpointTime(c.IssuedAt) && !c.IssuedAt.Before(c.Command.NotBefore) && checkpointTime(c.NotBefore) && c.NotBefore.Equal(c.IssuedAt.Add(OrdinaryResumeRecoveryGrantDrain)) && checkpointPrelaunchBounded(c)
}
func (c OrdinaryResumeRecoveryRepairCommand) SHA256() string {
	if !c.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/ordinary-resume-recovery-repair-command/v1", c)
}

type OrdinaryResumeRecoveryRepairPreparationRequest struct {
	Version int                                      `json:"version"`
	Repair  OrdinaryResumeRecoveryRepairCommand      `json:"repair"`
	Request OrdinaryResumeRecoveryPreparationRequest `json:"request"`
}

func (q OrdinaryResumeRecoveryRepairPreparationRequest) Valid() bool {
	return q.Version == 1 && q.Repair.Valid() && q.Request.Valid() && q.Request.Command.SHA256() == q.Repair.Command.SHA256() && !q.Request.IssuedAt.Before(q.Repair.NotBefore) && checkpointPrelaunchBounded(q)
}
func (q OrdinaryResumeRecoveryRepairPreparationRequest) ValidAt(now time.Time) bool {
	return q.Valid() && q.Request.ValidAt(now)
}
func (q OrdinaryResumeRecoveryRepairPreparationRequest) SHA256() string {
	if !q.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/ordinary-resume-recovery-repair-preparation-request/v1", q)
}

type OrdinaryResumeRecoveryRepairPreparation struct {
	Version       int                               `json:"version"`
	RepairSHA256  string                            `json:"repair_sha256"`
	RequestSHA256 string                            `json:"request_sha256"`
	Preparation   OrdinaryResumeRecoveryPreparation `json:"preparation"`
}

func (p OrdinaryResumeRecoveryRepairPreparation) ValidFor(c OrdinaryResumeRecoveryRepairCommand) bool {
	return c.Valid() && p.Version == 1 && p.RepairSHA256 == c.SHA256() && digestPattern.MatchString(p.RequestSHA256) && p.Preparation.ValidFor(c.Command) && !p.Preparation.PreparedAt.Before(c.NotBefore) && checkpointPrelaunchBounded(p)
}

type OrdinaryResumeRecoveryRepairExecution struct {
	Repair      OrdinaryResumeRecoveryRepairCommand     `json:"repair"`
	Preparation OrdinaryResumeRecoveryRepairPreparation `json:"preparation"`
}

func (e OrdinaryResumeRecoveryRepairExecution) Valid() bool {
	return e.Repair.Valid() && e.Preparation.ValidFor(e.Repair) && checkpointPrelaunchBounded(e)
}
func (e OrdinaryResumeRecoveryRepairExecution) SHA256() string {
	if !e.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/ordinary-resume-recovery-repair-execution/v1", e)
}
func (e OrdinaryResumeRecoveryRepairExecution) OrdinaryExecution() OrdinaryResumeRecoveryExecution {
	return OrdinaryResumeRecoveryExecution{Command: e.Repair.Command, Preparation: e.Preparation.Preparation}
}

type OrdinaryResumeRecoveryRepairResult struct {
	Version   int                                   `json:"version"`
	Execution OrdinaryResumeRecoveryRepairExecution `json:"execution"`
	Recovery  OrdinaryResumeRecoveryResult          `json:"recovery"`
}

func (r OrdinaryResumeRecoveryRepairResult) ValidFor(c OrdinaryResumeRecoveryRepairCommand) bool {
	return r.Version == 1 && c.Valid() && r.Execution.Valid() && r.Execution.Repair.SHA256() == c.SHA256() && r.Execution.OrdinaryExecution().AcceptsResult(r.Recovery) && checkpointPrelaunchBounded(r)
}
func (r OrdinaryResumeRecoveryRepairResult) SHA256() string {
	if !r.ValidFor(r.Execution.Repair) {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/ordinary-resume-recovery-repair-result/v1", r)
}
func (e OrdinaryResumeRecoveryRepairExecution) AcceptsResult(r OrdinaryResumeRecoveryRepairResult) bool {
	return e.Valid() && r.ValidFor(e.Repair) && r.Execution.SHA256() == e.SHA256()
}
