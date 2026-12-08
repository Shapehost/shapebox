package hostruntime

import (
	"github.com/shapehost/shapebox/internal/checkpoint"
	"time"
)

// TransitionAmbiguousDisposalCommand only disposes the quarantined copy from one
// exact terminal retirement; it cannot remove source or checkpoint artifacts.
type TransitionAmbiguousDisposalCommand struct {
	Version     int                       `json:"version"`
	OperationID string                    `json:"operation_id"`
	Retirement  TransitionAmbiguousResult `json:"retirement"`
	IssuedAt    time.Time                 `json:"issued_at"`
}

func (c TransitionAmbiguousDisposalCommand) Valid() bool {
	r := c.Retirement
	return c.Version == 1 && r.validSelf() && c.OperationID != r.Command.OperationID && transitionOperationDistinct(c.OperationID, r.Command.Execution.Request.Command, r.Command.ExpectedOwnership) && checkpointTime(c.IssuedAt) && !c.IssuedAt.Before(r.CompletedAt) && checkpointPrelaunchBounded(c)
}
func (c TransitionAmbiguousDisposalCommand) SHA256() string {
	if !c.Valid() {
		return ""
	}
	return c.digest()
}

// digest is SHA256 for a command the caller has already validated. Each
// enclosing preparation, drain and result embeds this command and its whole
// retirement chain; re-validating it per derived value compounded per layer.
func (c TransitionAmbiguousDisposalCommand) digest() string {
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-ambiguous-disposal-command/v1", c)
}
func (c TransitionAmbiguousDisposalCommand) CopyBudgetMiB() int64 {
	if !c.Valid() {
		return 0
	}
	return c.copyBudgetMiB()
}

// copyBudgetMiB is CopyBudgetMiB for an already validated command.
func (c TransitionAmbiguousDisposalCommand) copyBudgetMiB() int64 {
	r := c.Retirement.Command.Execution.Request.Command.Manifest.Resources
	return r.MemoryMiB + r.DiskMiB + 64
}

type TransitionAmbiguousDisposalPreparationRequest struct {
	Version   int                                `json:"version"`
	Command   TransitionAmbiguousDisposalCommand `json:"command"`
	IssuedAt  time.Time                          `json:"issued_at"`
	ExpiresAt time.Time                          `json:"expires_at"`
}

func (q TransitionAmbiguousDisposalPreparationRequest) Valid() bool {
	return q.Version == 1 && q.Command.Valid() && checkpointTime(q.IssuedAt) && checkpointTime(q.ExpiresAt) && !q.IssuedAt.Before(q.Command.IssuedAt) && q.ExpiresAt.After(q.IssuedAt) && q.ExpiresAt.Sub(q.IssuedAt) <= 10*time.Minute
}
func (q TransitionAmbiguousDisposalPreparationRequest) ValidAt(t time.Time) bool {
	return q.Valid() && !t.Before(q.IssuedAt) && t.Before(q.ExpiresAt)
}
func (q TransitionAmbiguousDisposalPreparationRequest) SHA256() string {
	if !q.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-ambiguous-disposal-prepare/v1", q)
}

type TransitionAmbiguousDisposalPreparation struct {
	Version              int       `json:"version"`
	CommandSHA256        string    `json:"command_sha256"`
	RequestSHA256        string    `json:"request_sha256"`
	SessionID            string    `json:"session_id"`
	InventorySHA256      string    `json:"inventory_sha256"`
	ExistingResultSHA256 string    `json:"existing_result_sha256,omitempty"`
	PreparedAt           time.Time `json:"prepared_at"`
	ExpiresAt            time.Time `json:"expires_at"`
}

func (p TransitionAmbiguousDisposalPreparation) ValidFor(c TransitionAmbiguousDisposalCommand) bool {
	return p.Version == 1 && c.Valid() && p.validForValid(c, c.digest())
}

// validForValid is ValidFor for a validated command whose digest is commandSHA.
func (p TransitionAmbiguousDisposalPreparation) validForValid(c TransitionAmbiguousDisposalCommand, commandSHA string) bool {
	return p.Version == 1 && p.CommandSHA256 == commandSHA && digestPattern.MatchString(p.RequestSHA256) && operationPattern.MatchString(p.SessionID) && digestPattern.MatchString(p.InventorySHA256) && (p.ExistingResultSHA256 == "" || digestPattern.MatchString(p.ExistingResultSHA256)) && checkpointTime(p.PreparedAt) && checkpointTime(p.ExpiresAt) && !p.PreparedAt.Before(c.IssuedAt) && p.ExpiresAt.After(p.PreparedAt) && p.ExpiresAt.Sub(p.PreparedAt) <= 10*time.Minute
}

type TransitionAmbiguousDisposalExecution struct {
	Command     TransitionAmbiguousDisposalCommand     `json:"command"`
	Preparation TransitionAmbiguousDisposalPreparation `json:"preparation"`
}

func (e TransitionAmbiguousDisposalExecution) Valid() bool { return e.Preparation.ValidFor(e.Command) }
func (e TransitionAmbiguousDisposalExecution) SHA256() string {
	if !e.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-ambiguous-disposal-execution/v1", e)
}

type TransitionAmbiguousDisposalResult struct {
	Drain               TransitionAmbiguousDrain               `json:"drain"`
	Version             int                                    `json:"version"`
	Command             TransitionAmbiguousDisposalCommand     `json:"command"`
	Preparation         TransitionAmbiguousDisposalPreparation `json:"preparation"`
	QuarantineSHA256    string                                 `json:"quarantine_sha256"`
	ObjectsRemoved      bool                                   `json:"objects_removed"`
	ReleasedCopyDiskMiB int64                                  `json:"released_copy_disk_mib"`
	CompletedAt         time.Time                              `json:"completed_at"`
}

func (r TransitionAmbiguousDisposalResult) ValidFor(c TransitionAmbiguousDisposalCommand) bool {
	if r.Version != 1 || !c.Valid() {
		return false
	}
	commandSHA := c.digest()
	return r.Command.SHA256() == commandSHA && r.validForValid(c, commandSHA)
}

// validSelf is ValidFor(r.Command). The embedded command is the bound command,
// so it is validated once; r.Command.SHA256() == c.SHA256() holds trivially.
func (r TransitionAmbiguousDisposalResult) validSelf() bool {
	c := r.Command
	return r.Version == 1 && c.Valid() && r.validForValid(c, c.digest())
}

// validForValid is ValidFor without the command checks: c is valid, its digest
// is commandSHA, and r.Command has been bound to it by the caller.
func (r TransitionAmbiguousDisposalResult) validForValid(c TransitionAmbiguousDisposalCommand, commandSHA string) bool {
	return r.Version == 1 && r.Drain.validForValid(c, commandSHA) && !r.CompletedAt.Before(r.Drain.DrainedAt) && r.Preparation.validForValid(c, commandSHA) && r.QuarantineSHA256 == c.Retirement.QuarantineSHA256 && r.ObjectsRemoved && r.ReleasedCopyDiskMiB == c.copyBudgetMiB() && checkpointTime(r.CompletedAt) && !r.CompletedAt.Before(r.Preparation.PreparedAt) && r.CompletedAt.Before(r.Preparation.ExpiresAt) && checkpointPrelaunchBounded(r)
}
func (r TransitionAmbiguousDisposalResult) SHA256() string {
	if !r.validSelf() {
		return ""
	}
	return r.digest()
}

// digest is SHA256 for a result already validated against its own command.
func (r TransitionAmbiguousDisposalResult) digest() string {
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-ambiguous-disposal-result/v1", r)
}

func (r TransitionAmbiguousDisposalResult) StoreDisposal() checkpoint.ResumeRetirementDisposalReference {
	if !r.validSelf() {
		return checkpoint.ResumeRetirementDisposalReference{}
	}
	// r.Command.Valid() covers its retirement's validity against its own command.
	return checkpoint.ResumeRetirementDisposalReference{Version: 1, OperationID: r.Command.OperationID, RetirementSHA256: r.Command.Retirement.storeRetirement().SHA256(), ReceiptSHA256: r.digest(), DisposedAt: r.CompletedAt}
}

// AcceptsResult binds fresh completion to the current preparation, or explicit
// repair to an already-published immutable receipt digest.
func (e TransitionAmbiguousDisposalExecution) AcceptsResult(r TransitionAmbiguousDisposalResult) bool {
	if !e.Valid() || !r.ValidFor(e.Command) {
		return false
	}
	if e.Preparation.ExistingResultSHA256 != "" {
		return r.SHA256() == e.Preparation.ExistingResultSHA256
	}
	return r.Preparation == e.Preparation
}

// A durable resource drain receipt precedes any backing unlink. Repair after
// partial unlink requires this exact receipt and repeats absence checks; an
// absent cgroup alone cannot replace the original ambiguous terminal proof.
type TransitionAmbiguousDrain struct {
	Version          int       `json:"version"`
	CommandSHA256    string    `json:"command_sha256"`
	PreparedSHA256   string    `json:"prepared_sha256"`
	RetirementSHA256 string    `json:"retirement_sha256"`
	DrainedAt        time.Time `json:"drained_at"`
}

func (d TransitionAmbiguousDrain) ValidFor(c TransitionAmbiguousDisposalCommand) bool {
	return c.Valid() && d.validForValid(c, c.digest())
}

// validForValid is ValidFor for a validated command whose digest is commandSHA.
// c.Valid() proves c.Retirement valid for its own command, so its receipt
// digest needs no re-validation.
func (d TransitionAmbiguousDrain) validForValid(c TransitionAmbiguousDisposalCommand, commandSHA string) bool {
	pin, err := c.Retirement.Command.Prepared.SHA256()
	return err == nil && d.Version == 1 && d.CommandSHA256 == commandSHA && d.PreparedSHA256 == pin && d.RetirementSHA256 == c.Retirement.digest() && checkpointTime(d.DrainedAt) && !d.DrainedAt.Before(c.IssuedAt)
}
