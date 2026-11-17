package hostruntime

import "time"

// OrdinaryResumeDisposalCommand consumes only the failed copy named by an
// accepted ordinary terminal drain. It cannot retire a never-launched attempt,
// change original claimed ownership, or remove source/checkpoint payloads.
type OrdinaryResumeDisposalCommand struct {
	Version      int                          `json:"version"`
	OperationID  string                       `json:"operation_id"`
	Recovery     OrdinaryResumeRecoveryResult `json:"recovery"`
	HelperSHA256 string                       `json:"helper_sha256"`
	IssuedAt     time.Time                    `json:"issued_at"`
}

func (c OrdinaryResumeDisposalCommand) Valid() bool {
	r := c.Recovery.Command.Resume
	return c.Version == 1 && operationPattern.MatchString(c.OperationID) && c.Recovery.validFor(c.Recovery.Command, true) && c.OperationID != c.Recovery.Command.OperationID && c.OperationID != r.Identity.OperationID && c.OperationID != r.Manifest.Source.StartOperationID && c.OperationID != r.Manifest.Source.SuspendOperationID && c.OperationID != r.Manifest.Source.DiskOwnerOperationID && digestPattern.MatchString(c.HelperSHA256) && checkpointTime(c.IssuedAt) && !c.IssuedAt.Before(c.Recovery.CompletedAt) && checkpointPrelaunchBounded(c)
}
func (c OrdinaryResumeDisposalCommand) SHA256() string {
	if !c.Valid() {
		return ""
	}
	return c.digest()
}

// digest equals SHA256 for a command the caller has already validated.
func (c OrdinaryResumeDisposalCommand) digest() string {
	return checkpointPrelaunchHash("agents-cloud/ordinary-resume-disposal-command/v1", c)
}
func (c OrdinaryResumeDisposalCommand) CopyBudgetMiB() int64 {
	if !c.Valid() {
		return 0
	}
	return c.copyBudgetMiB()
}
func (c OrdinaryResumeDisposalCommand) copyBudgetMiB() int64 {
	r := c.Recovery.Command.Resume.Manifest.Resources
	return r.MemoryMiB + r.DiskMiB + 64
}

// OrdinaryResumeDisposalRepair is explicit authority to continue one uncertain
// disposal execution. Zero selects the initial attempt; a repair never claims
// that the prior issued execution reached the helper.
type OrdinaryResumeDisposalRepair struct {
	Generation           int    `json:"generation"`
	OperationID          string `json:"operation_id"`
	PriorExecutionSHA256 string `json:"prior_execution_sha256"`
}

func (r OrdinaryResumeDisposalRepair) IsZero() bool { return r == (OrdinaryResumeDisposalRepair{}) }
func (r OrdinaryResumeDisposalRepair) Valid() bool {
	return r.Generation >= 1 && r.Generation <= 16 && operationPattern.MatchString(r.OperationID) && digestPattern.MatchString(r.PriorExecutionSHA256)
}
func (r OrdinaryResumeDisposalRepair) ValidFor(c OrdinaryResumeDisposalCommand) bool {
	return r.IsZero() || (r.Valid() && r.OperationID != c.OperationID && r.OperationID != c.Recovery.Command.OperationID && r.OperationID != c.Recovery.Command.Resume.Identity.OperationID && r.OperationID != c.Recovery.Command.Resume.Manifest.Source.StartOperationID && r.OperationID != c.Recovery.Command.Resume.Manifest.Source.SuspendOperationID && r.OperationID != c.Recovery.Command.Resume.Manifest.Source.DiskOwnerOperationID)
}

type OrdinaryResumeDisposalPreparationRequest struct {
	Repair    OrdinaryResumeDisposalRepair  `json:"repair"`
	Version   int                           `json:"version"`
	Command   OrdinaryResumeDisposalCommand `json:"command"`
	IssuedAt  time.Time                     `json:"issued_at"`
	ExpiresAt time.Time                     `json:"expires_at"`
}

func (q OrdinaryResumeDisposalPreparationRequest) Valid() bool {
	return q.Version == 1 && q.Command.Valid() && q.Repair.ValidFor(q.Command) && checkpointTime(q.IssuedAt) && !q.IssuedAt.Before(q.Command.IssuedAt) && checkpointTime(q.ExpiresAt) && q.ExpiresAt.After(q.IssuedAt) && q.ExpiresAt.Sub(q.IssuedAt) <= 5*time.Minute && checkpointPrelaunchBounded(q)
}
func (q OrdinaryResumeDisposalPreparationRequest) ValidAt(now time.Time) bool {
	return q.Valid() && !now.Before(q.IssuedAt) && now.Before(q.ExpiresAt)
}
func (q OrdinaryResumeDisposalPreparationRequest) SHA256() string {
	if !q.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/ordinary-resume-disposal-preparation-request/v1", q)
}

type OrdinaryResumeDisposalPreparation struct {
	Repair           OrdinaryResumeDisposalRepair   `json:"repair"`
	Version          int                            `json:"version"`
	CommandSHA256    string                         `json:"command_sha256"`
	RequestSHA256    string                         `json:"request_sha256"`
	SessionID        string                         `json:"session_id"`
	InventorySHA256  string                         `json:"inventory_sha256"`
	QuarantineSHA256 string                         `json:"quarantine_sha256"`
	Executor         OrdinaryResumeRecoveryExecutor `json:"executor"`
	RootBytes        int64                          `json:"root_bytes"`
	DataBytes        int64                          `json:"data_bytes"`
	PreparedAt       time.Time                      `json:"prepared_at"`
	ExpiresAt        time.Time                      `json:"expires_at"`
}

func (p OrdinaryResumeDisposalPreparation) ValidFor(c OrdinaryResumeDisposalCommand) bool {
	return c.Valid() && p.validForValid(c, c.digest())
}

// validForValid is ValidFor for a validated command whose digest is commandSHA.
func (p OrdinaryResumeDisposalPreparation) validForValid(c OrdinaryResumeDisposalCommand, commandSHA string) bool {
	historical := c.Recovery.Command.Prepared
	e := p.Executor
	return p.Version == 1 && p.Repair.ValidFor(c) && p.CommandSHA256 == commandSHA && digestPattern.MatchString(p.RequestSHA256) && operationPattern.MatchString(p.SessionID) && digestPattern.MatchString(p.InventorySHA256) && digestPattern.MatchString(p.QuarantineSHA256) && e.Version == 1 && e.HostBootID == historical.BootID && e.Process.Valid() && e.Executable.Valid() && e.HelperSHA256 == c.HelperSHA256 && e.Process.PID != historical.Helper.PID && e.Process.PID != c.Recovery.Command.Launched.Process.PID && checkpointTime(e.ObservedAt) && !e.ObservedAt.Before(c.IssuedAt) && p.RootBytes == historical.RootSize && p.DataBytes == historical.DataSize && checkpointTime(p.PreparedAt) && !p.PreparedAt.Before(e.ObservedAt) && checkpointTime(p.ExpiresAt) && p.ExpiresAt.After(p.PreparedAt) && p.ExpiresAt.Sub(p.PreparedAt) <= 5*time.Minute && checkpointPrelaunchBounded(p)
}

type OrdinaryResumeDisposalExecution struct {
	Command     OrdinaryResumeDisposalCommand     `json:"command"`
	Preparation OrdinaryResumeDisposalPreparation `json:"preparation"`
}

func (e OrdinaryResumeDisposalExecution) Valid() bool {
	return e.Command.Valid() && e.validForValid(e.Command.digest())
}
func (e OrdinaryResumeDisposalExecution) validForValid(commandSHA string) bool {
	return e.Preparation.validForValid(e.Command, commandSHA) && checkpointPrelaunchBounded(e)
}
func (e OrdinaryResumeDisposalExecution) SHA256() string {
	if !e.Valid() {
		return ""
	}
	return e.digest()
}
func (e OrdinaryResumeDisposalExecution) digest() string {
	return checkpointPrelaunchHash("agents-cloud/ordinary-resume-disposal-execution/v1", e)
}

type OrdinaryResumeDisposalResult struct {
	Version                    int                               `json:"version"`
	Command                    OrdinaryResumeDisposalCommand     `json:"command"`
	Preparation                OrdinaryResumeDisposalPreparation `json:"preparation"`
	ExecutionSHA256            string                            `json:"execution_sha256"`
	TerminalFenceSHA256        string                            `json:"terminal_fence_sha256"`
	QuarantineSHA256           string                            `json:"quarantine_sha256"`
	ObjectsRemoved             bool                              `json:"objects_removed"`
	SourcePayloadPreserved     bool                              `json:"source_payload_preserved"`
	CheckpointPayloadPreserved bool                              `json:"checkpoint_payload_preserved"`
	RemovedRootBytes           int64                             `json:"removed_root_bytes"`
	RemovedDataBytes           int64                             `json:"removed_data_bytes"`
	ReleasedCopyDiskMiB        int64                             `json:"released_copy_disk_mib"`
	CompletedAt                time.Time                         `json:"completed_at"`
}

func (r OrdinaryResumeDisposalResult) ValidFor(c OrdinaryResumeDisposalCommand) bool {
	return r.validFor(c, false)
}

// validFor validates c once and reuses its digests. own reports that c is
// r.Command itself, whose digest then trivially matches.
func (r OrdinaryResumeDisposalResult) validFor(c OrdinaryResumeDisposalCommand, own bool) bool {
	if !c.Valid() {
		return false
	}
	commandSHA := c.digest()
	e := OrdinaryResumeDisposalExecution{Command: c, Preparation: r.Preparation}
	return r.Version == 1 && (own || r.Command.SHA256() == commandSHA) && e.validForValid(commandSHA) && r.ExecutionSHA256 == e.digest() && r.TerminalFenceSHA256 == c.Recovery.FenceSHA256 && r.QuarantineSHA256 == r.Preparation.QuarantineSHA256 && r.ObjectsRemoved && r.SourcePayloadPreserved && r.CheckpointPayloadPreserved && r.RemovedRootBytes == r.Preparation.RootBytes && r.RemovedDataBytes == r.Preparation.DataBytes && r.ReleasedCopyDiskMiB == c.copyBudgetMiB() && checkpointTime(r.CompletedAt) && !r.CompletedAt.Before(r.Preparation.PreparedAt) && r.CompletedAt.Before(r.Preparation.ExpiresAt) && checkpointPrelaunchBounded(r)
}
func (r OrdinaryResumeDisposalResult) SHA256() string {
	if !r.validFor(r.Command, true) {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/ordinary-resume-disposal-result/v1", r)
}
func (e OrdinaryResumeDisposalExecution) AcceptsResult(r OrdinaryResumeDisposalResult) bool {
	// With equal preparations, r.ValidFor(e.Command) already proves e.Valid()
	// and r.ExecutionSHA256 == e.SHA256().
	return r.Preparation == e.Preparation && r.ValidFor(e.Command)
}

// OrdinaryResumeDisposalProgress reports protected journal identity only. It is
// not executor absence, resource cleanup, readiness or execution authorization.
type OrdinaryResumeDisposalProgress struct {
	Version             int    `json:"version"`
	CommandSHA256       string `json:"command_sha256"`
	ExecutionPresent    bool   `json:"execution_present"`
	LastExecutionSHA256 string `json:"last_execution_sha256,omitempty"`
	RepairGeneration    int    `json:"repair_generation"`
}

func (p OrdinaryResumeDisposalProgress) ValidFor(c OrdinaryResumeDisposalCommand) bool {
	if !c.Valid() || p.Version != 1 || p.CommandSHA256 != c.digest() {
		return false
	}
	if !p.ExecutionPresent {
		return p.LastExecutionSHA256 == "" && p.RepairGeneration == 0
	}
	return digestPattern.MatchString(p.LastExecutionSHA256) && p.RepairGeneration >= 0 && p.RepairGeneration <= 16
}
