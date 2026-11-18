package hostruntime

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

// OrdinaryResumeCleanupCommand preserves failed-resume ownership while
// separately authorizing removal of its exact retained source lineage.
type OrdinaryResumeCleanupCommand struct {
	Version              int                          `json:"version"`
	OperationID          string                       `json:"operation_id"`
	Disposal             OrdinaryResumeDisposalResult `json:"disposal"`
	HelperSHA256         string                       `json:"helper_sha256"`
	IssuedAt             time.Time                    `json:"issued_at"`
	StartOperationID     string                       `json:"start_operation_id"`
	StartCommandSHA256   string                       `json:"start_command_sha256"`
	DiskOwnerOperationID string                       `json:"disk_owner_operation_id"`
	ProfileSHA256        string                       `json:"profile_sha256"`
	Checkpoints          []CheckpointPin              `json:"checkpoints"`
	ChainSHA256          string                       `json:"chain_sha256"`
}

// OrdinaryResumeCleanupFamily is the owner-workspace directory holding the
// protected cleanup journal and its completed receipt.
const OrdinaryResumeCleanupFamily = "ordinary-resume-cleanups"

const OrdinaryResumeCleanupCommandMaxBytes = 256 << 10
const OrdinaryResumeCleanupMaxBytes = 512 << 10

func ordinaryCleanupBounded(v any) bool {
	b, e := json.Marshal(v)
	return e == nil && len(b) <= OrdinaryResumeCleanupMaxBytes
}
func ordinaryCleanupHash(domain string, v any) string {
	b, e := json.Marshal(v)
	if e != nil || len(b) > OrdinaryResumeCleanupMaxBytes {
		return ""
	}
	h := sha256.Sum256(append([]byte(domain+"\x00"), b...))
	return hex.EncodeToString(h[:])
}
func (c OrdinaryResumeCleanupCommand) distinct(id string) bool {
	r := c.Disposal.Command.Recovery.Command.Resume
	for _, v := range []string{c.Disposal.Command.OperationID, c.Disposal.Command.Recovery.Command.OperationID, r.Identity.OperationID, r.Manifest.Source.StartOperationID, r.Manifest.Source.SuspendOperationID, r.Manifest.Source.DiskOwnerOperationID, c.StartOperationID, c.DiskOwnerOperationID} {
		if id == v {
			return false
		}
	}
	for _, pin := range c.Checkpoints {
		if id == pin.CheckpointID {
			return false
		}
	}
	return operationPattern.MatchString(id)
}
func (c OrdinaryResumeCleanupCommand) Valid() bool {
	b, e := json.Marshal(c)
	if e != nil || len(b) > OrdinaryResumeCleanupCommandMaxBytes || c.Version != 1 || !c.Disposal.validFor(c.Disposal.Command, true) || !c.distinct(c.OperationID) || !digestPattern.MatchString(c.HelperSHA256) || !checkpointTime(c.IssuedAt) || c.IssuedAt.Before(c.Disposal.CompletedAt) || !operationPattern.MatchString(c.StartOperationID) || !operationPattern.MatchString(c.DiskOwnerOperationID) || c.StartOperationID != c.DiskOwnerOperationID || !digestPattern.MatchString(c.StartCommandSHA256) || !digestPattern.MatchString(c.ProfileSHA256) || !digestPattern.MatchString(c.ChainSHA256) || len(c.Checkpoints) < 1 || len(c.Checkpoints) > 1024 {
		return false
	}
	r := c.Disposal.Command.Recovery.Command.Resume
	if c.DiskOwnerOperationID != r.Manifest.Source.DiskOwnerOperationID || c.ProfileSHA256 != r.Manifest.Source.ProfileSHA256 {
		return false
	}
	found := false
	for i, p := range c.Checkpoints {
		if !operationPattern.MatchString(p.CheckpointID) || !digestPattern.MatchString(p.ManifestSHA256) || (i > 0 && c.Checkpoints[i-1].CheckpointID >= p.CheckpointID) {
			return false
		}
		if p.CheckpointID == r.Manifest.CheckpointID && p.ManifestSHA256 == r.ManifestSHA256 {
			found = true
		}
	}
	return found
}
func (c OrdinaryResumeCleanupCommand) SHA256() string {
	if !c.Valid() {
		return ""
	}
	return c.digest()
}

// digest equals SHA256 for a command the caller has already validated. Nested
// checks use it so the embedded disposal/recovery chain is validated once
// rather than once per derived digest, which compounds per layer.
func (c OrdinaryResumeCleanupCommand) digest() string {
	return ordinaryCleanupHash("agents-cloud/ordinary-resume-cleanup-command/v1", c)
}

// OrdinaryResumeCleanupRepair is explicit authority to continue one uncertain
// cleanup execution. Zero selects the initial attempt; a repair never claims
// that the prior issued execution reached the helper.
type OrdinaryResumeCleanupRepair struct {
	Generation           int    `json:"generation"`
	OperationID          string `json:"operation_id"`
	PriorExecutionSHA256 string `json:"prior_execution_sha256"`
}

func (r OrdinaryResumeCleanupRepair) IsZero() bool { return r == (OrdinaryResumeCleanupRepair{}) }
func (r OrdinaryResumeCleanupRepair) Valid() bool {
	return r.Generation >= 1 && r.Generation <= 16 && operationPattern.MatchString(r.OperationID) && digestPattern.MatchString(r.PriorExecutionSHA256)
}
func (r OrdinaryResumeCleanupRepair) ValidFor(c OrdinaryResumeCleanupCommand) bool {
	return r.IsZero() || (r.Valid() && r.OperationID != c.OperationID && c.distinct(r.OperationID))
}

type OrdinaryResumeCleanupPreparationRequest struct {
	Repair    OrdinaryResumeCleanupRepair  `json:"repair"`
	Version   int                          `json:"version"`
	Command   OrdinaryResumeCleanupCommand `json:"command"`
	IssuedAt  time.Time                    `json:"issued_at"`
	ExpiresAt time.Time                    `json:"expires_at"`
}

func (q OrdinaryResumeCleanupPreparationRequest) Valid() bool {
	return q.Version == 1 && q.Command.Valid() && q.Repair.ValidFor(q.Command) && checkpointTime(q.IssuedAt) && !q.IssuedAt.Before(q.Command.IssuedAt) && checkpointTime(q.ExpiresAt) && q.ExpiresAt.After(q.IssuedAt) && q.ExpiresAt.Sub(q.IssuedAt) <= 5*time.Minute && ordinaryCleanupBounded(q)
}
func (q OrdinaryResumeCleanupPreparationRequest) ValidAt(now time.Time) bool {
	return q.Valid() && !now.Before(q.IssuedAt) && now.Before(q.ExpiresAt)
}
func (q OrdinaryResumeCleanupPreparationRequest) SHA256() string {
	if !q.Valid() {
		return ""
	}
	return ordinaryCleanupHash("agents-cloud/ordinary-resume-cleanup-preparation-request/v1", q)
}

// Amounts are immutable initial-plan totals, not bytes removed by one repair.
// The control plane maps their proof to its authoritative allocation ledger.
type OrdinaryResumeCleanupAmounts struct {
	CheckpointCount   int   `json:"checkpoint_count"`
	CheckpointBytes   int64 `json:"checkpoint_bytes"`
	SourceCopyCount   int   `json:"source_copy_count"`
	SourceCopyBytes   int64 `json:"source_copy_bytes"`
	OriginalRootBytes int64 `json:"original_root_bytes"`
	OriginalDataBytes int64 `json:"original_data_bytes"`
}

func (a OrdinaryResumeCleanupAmounts) ValidFor(c OrdinaryResumeCleanupCommand) bool {
	h := c.Disposal.Command.Recovery.Command.Prepared
	return a.CheckpointCount == len(c.Checkpoints) && a.CheckpointBytes >= 0 && a.SourceCopyCount == len(c.Checkpoints)-1 && a.SourceCopyBytes >= 0 && (a.SourceCopyCount != 0 || a.SourceCopyBytes == 0) && a.OriginalRootBytes == h.RootSize && a.OriginalDataBytes == h.DataSize
}

type OrdinaryResumeCleanupPreparation struct {
	Version                  int                            `json:"version"`
	Repair                   OrdinaryResumeCleanupRepair    `json:"repair"`
	CommandSHA256            string                         `json:"command_sha256"`
	RequestSHA256            string                         `json:"request_sha256"`
	SessionID                string                         `json:"session_id"`
	PlanSHA256               string                         `json:"plan_sha256"`
	RemainingInventorySHA256 string                         `json:"remaining_inventory_sha256"`
	Executor                 OrdinaryResumeRecoveryExecutor `json:"executor"`
	Amounts                  OrdinaryResumeCleanupAmounts   `json:"amounts"`
	PreparedAt               time.Time                      `json:"prepared_at"`
	ExpiresAt                time.Time                      `json:"expires_at"`
}

func (p OrdinaryResumeCleanupPreparation) ValidFor(c OrdinaryResumeCleanupCommand) bool {
	return c.Valid() && p.validForValid(c, c.digest())
}

// validForValid is ValidFor for a validated command whose digest is commandSHA.
func (p OrdinaryResumeCleanupPreparation) validForValid(c OrdinaryResumeCleanupCommand, commandSHA string) bool {
	h := c.Disposal.Command.Recovery.Command.Prepared
	e := p.Executor
	return p.Version == 1 && p.Repair.ValidFor(c) && p.CommandSHA256 == commandSHA && digestPattern.MatchString(p.RequestSHA256) && operationPattern.MatchString(p.SessionID) && digestPattern.MatchString(p.PlanSHA256) && digestPattern.MatchString(p.RemainingInventorySHA256) && p.Amounts.ValidFor(c) && e.Version == 1 && e.HostBootID == h.BootID && e.Process.Valid() && e.Executable.Valid() && e.HelperSHA256 == c.HelperSHA256 && e.Process.PID != h.Helper.PID && e.Process.PID != c.Disposal.Command.Recovery.Command.Launched.Process.PID && checkpointTime(e.ObservedAt) && !e.ObservedAt.Before(c.IssuedAt) && checkpointTime(p.PreparedAt) && !p.PreparedAt.Before(e.ObservedAt) && checkpointTime(p.ExpiresAt) && p.ExpiresAt.After(p.PreparedAt) && p.ExpiresAt.Sub(p.PreparedAt) <= 5*time.Minute && ordinaryCleanupBounded(p)
}

type OrdinaryResumeCleanupExecution struct {
	Command     OrdinaryResumeCleanupCommand     `json:"command"`
	Preparation OrdinaryResumeCleanupPreparation `json:"preparation"`
}

func (e OrdinaryResumeCleanupExecution) Valid() bool {
	return e.Command.Valid() && e.validForValid(e.Command.digest())
}
func (e OrdinaryResumeCleanupExecution) validForValid(commandSHA string) bool {
	return e.Preparation.validForValid(e.Command, commandSHA) && ordinaryCleanupBounded(e)
}
func (e OrdinaryResumeCleanupExecution) SHA256() string {
	if !e.Valid() {
		return ""
	}
	return e.digest()
}
func (e OrdinaryResumeCleanupExecution) digest() string {
	return ordinaryCleanupHash("agents-cloud/ordinary-resume-cleanup-execution/v1", e)
}

type OrdinaryResumeCleanupResult struct {
	Version                    int                              `json:"version"`
	Command                    OrdinaryResumeCleanupCommand     `json:"command"`
	Preparation                OrdinaryResumeCleanupPreparation `json:"preparation"`
	ExecutionSHA256            string                           `json:"execution_sha256"`
	PlanSHA256                 string                           `json:"plan_sha256"`
	ChainSHA256                string                           `json:"chain_sha256"`
	CheckpointArtifactsRemoved bool                             `json:"checkpoint_artifacts_removed"`
	SourceCopiesRemoved        bool                             `json:"source_copies_removed"`
	OriginalOwnerRemoved       bool                             `json:"original_owner_removed"`
	Removed                    OrdinaryResumeCleanupAmounts     `json:"removed"`
	CompletedAt                time.Time                        `json:"completed_at"`
}

func (r OrdinaryResumeCleanupResult) ValidFor(c OrdinaryResumeCleanupCommand) bool {
	return r.validFor(c, false)
}

// validFor validates c once and reuses its digests. own reports that c is
// r.Command itself, whose digest then trivially matches.
func (r OrdinaryResumeCleanupResult) validFor(c OrdinaryResumeCleanupCommand, own bool) bool {
	if !c.Valid() {
		return false
	}
	commandSHA := c.digest()
	e := OrdinaryResumeCleanupExecution{Command: c, Preparation: r.Preparation}
	return r.Version == 1 && (own || r.Command.SHA256() == commandSHA) && e.validForValid(commandSHA) && r.ExecutionSHA256 == e.digest() && r.PlanSHA256 == r.Preparation.PlanSHA256 && r.ChainSHA256 == c.ChainSHA256 && r.CheckpointArtifactsRemoved && r.SourceCopiesRemoved && r.OriginalOwnerRemoved && r.Removed == r.Preparation.Amounts && checkpointTime(r.CompletedAt) && !r.CompletedAt.Before(r.Preparation.PreparedAt) && r.CompletedAt.Before(r.Preparation.ExpiresAt) && ordinaryCleanupBounded(r)
}
func (r OrdinaryResumeCleanupResult) SHA256() string {
	if !r.validFor(r.Command, true) {
		return ""
	}
	return ordinaryCleanupHash("agents-cloud/ordinary-resume-cleanup-result/v1", r)
}
func (e OrdinaryResumeCleanupExecution) AcceptsResult(r OrdinaryResumeCleanupResult) bool {
	// With equal preparations, r.ValidFor(e.Command) already proves e.Valid()
	// and r.ExecutionSHA256 == e.SHA256().
	return r.Preparation == e.Preparation && r.ValidFor(e.Command)
}

// OrdinaryResumeCleanupProgress reports protected journal identity only. It is
// not executor absence, resource cleanup, readiness or execution authorization.
type OrdinaryResumeCleanupProgress struct {
	Version             int    `json:"version"`
	CommandSHA256       string `json:"command_sha256"`
	ExecutionPresent    bool   `json:"execution_present"`
	LastExecutionSHA256 string `json:"last_execution_sha256,omitempty"`
	RepairGeneration    int    `json:"repair_generation"`
}

func (p OrdinaryResumeCleanupProgress) ValidFor(c OrdinaryResumeCleanupCommand) bool {
	if !c.Valid() || p.Version != 1 || p.CommandSHA256 != c.digest() {
		return false
	}
	if !p.ExecutionPresent {
		return p.LastExecutionSHA256 == "" && p.RepairGeneration == 0
	}
	return digestPattern.MatchString(p.LastExecutionSHA256) && p.RepairGeneration >= 0 && p.RepairGeneration <= 16
}
