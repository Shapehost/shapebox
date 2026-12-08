package hostruntime

import (
	"github.com/shapehost/shapebox/internal/checkpoint"
	"time"
)

type TransitionAmbiguousPreparationRequest struct {
	Version   int                        `json:"version"`
	Command   TransitionAmbiguousCommand `json:"command"`
	IssuedAt  time.Time                  `json:"issued_at"`
	ExpiresAt time.Time                  `json:"expires_at"`
}

func (q TransitionAmbiguousPreparationRequest) Valid() bool {
	return q.Version == 1 && q.Command.Valid() && checkpointTime(q.IssuedAt) && checkpointTime(q.ExpiresAt) && !q.IssuedAt.Before(q.Command.IssuedAt) && q.ExpiresAt.After(q.IssuedAt) && q.ExpiresAt.Sub(q.IssuedAt) <= 10*time.Minute
}
func (q TransitionAmbiguousPreparationRequest) ValidAt(t time.Time) bool {
	return q.Valid() && !t.Before(q.IssuedAt) && t.Before(q.ExpiresAt)
}
func (q TransitionAmbiguousPreparationRequest) SHA256() string {
	if !q.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-ambiguous-prepare/v1", q)
}

// Preparation binds the protected executor inventory to an exclusive helper
// session. A grant must bind this exact hash and cannot exceed its deadline.
type TransitionAmbiguousPreparation struct {
	Version              int       `json:"version"`
	CommandSHA256        string    `json:"command_sha256"`
	RequestSHA256        string    `json:"request_sha256"`
	SessionID            string    `json:"session_id"`
	InventorySHA256      string    `json:"inventory_sha256"`
	ExistingResultSHA256 string    `json:"existing_result_sha256,omitempty"`
	PreparedAt           time.Time `json:"prepared_at"`
	ExpiresAt            time.Time `json:"expires_at"`
}

func (p TransitionAmbiguousPreparation) ValidFor(c TransitionAmbiguousCommand) bool {
	return c.Valid() && p.validForValid(c, c.digest())
}

// validForValid is ValidFor for a validated command whose digest is commandSHA.
func (p TransitionAmbiguousPreparation) validForValid(c TransitionAmbiguousCommand, commandSHA string) bool {
	return p.Version == 1 && p.CommandSHA256 == commandSHA && digestPattern.MatchString(p.RequestSHA256) && operationPattern.MatchString(p.SessionID) && digestPattern.MatchString(p.InventorySHA256) && (p.ExistingResultSHA256 == "" || digestPattern.MatchString(p.ExistingResultSHA256)) && checkpointTime(p.PreparedAt) && checkpointTime(p.ExpiresAt) && !p.PreparedAt.Before(c.IssuedAt) && p.ExpiresAt.After(p.PreparedAt) && p.ExpiresAt.Sub(p.PreparedAt) <= 10*time.Minute
}

type TransitionAmbiguousExecution struct {
	Command     TransitionAmbiguousCommand     `json:"command"`
	Preparation TransitionAmbiguousPreparation `json:"preparation"`
}

func (e TransitionAmbiguousExecution) Valid() bool { return e.Preparation.ValidFor(e.Command) }
func (e TransitionAmbiguousExecution) SHA256() string {
	if !e.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-ambiguous-execution/v1", e)
}

type TransitionAmbiguousResult struct {
	Version          int                            `json:"version"`
	Command          TransitionAmbiguousCommand     `json:"command"`
	Preparation      TransitionAmbiguousPreparation `json:"preparation"`
	Absence          TransitionAmbiguousAbsence     `json:"absence"`
	QuarantineSHA256 string                         `json:"quarantine_sha256"`
	RetainedDiskMiB  int64                          `json:"retained_disk_mib"`
	CompletedAt      time.Time                      `json:"completed_at"`
}

func (r TransitionAmbiguousResult) ValidFor(c TransitionAmbiguousCommand) bool {
	if !c.Valid() {
		return false
	}
	commandSHA := c.digest()
	return r.Command.SHA256() == commandSHA && r.validForValid(c, commandSHA)
}

// validSelf is ValidFor(r.Command). The embedded command is the bound command,
// so it is validated once; r.Command.SHA256() == c.SHA256() holds trivially.
func (r TransitionAmbiguousResult) validSelf() bool {
	c := r.Command
	return c.Valid() && r.validForValid(c, c.digest())
}

// validForValid is ValidFor without the command checks: c is valid, its digest
// is commandSHA, and r.Command has been bound to it by the caller.
func (r TransitionAmbiguousResult) validForValid(c TransitionAmbiguousCommand, commandSHA string) bool {
	b := c.Execution.Request.Command.Manifest.Resources
	return r.Version == 1 && r.Preparation.validForValid(c, commandSHA) && r.Absence.validForValid(c, commandSHA) && !r.Absence.ObservedAt.Before(r.Preparation.PreparedAt) && checkpointTime(r.CompletedAt) && !r.CompletedAt.Before(r.Absence.ObservedAt) && r.CompletedAt.Before(r.Preparation.ExpiresAt) && digestPattern.MatchString(r.QuarantineSHA256) && r.RetainedDiskMiB >= 0 && r.RetainedDiskMiB <= b.MemoryMiB+b.DiskMiB+64 && checkpointPrelaunchBounded(r)
}
func (r TransitionAmbiguousResult) SHA256() string {
	if !r.validSelf() {
		return ""
	}
	return r.digest()
}

// digest is SHA256 for a result already validated against its own command.
func (r TransitionAmbiguousResult) digest() string {
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-ambiguous-result/v1", r)
}
func (r TransitionAmbiguousResult) StoreRetirement() checkpoint.TransitionAmbiguousRetirement {
	if !r.validSelf() {
		return checkpoint.TransitionAmbiguousRetirement{}
	}
	return r.storeRetirement()
}

// storeRetirement is StoreRetirement for a result already validated against its
// own command.
func (r TransitionAmbiguousResult) storeRetirement() checkpoint.TransitionAmbiguousRetirement {
	pin, _ := r.Command.Prepared.SHA256()
	return checkpoint.TransitionAmbiguousRetirement{Version: 1, ClaimSHA256: r.Command.ExpectedOwnership.ClaimSHA256(), ExecutionSHA256: r.Command.Execution.SHA256(), PreparedSHA256: pin, AbsenceSHA256: r.Absence.SHA256(), ReceiptSHA256: r.digest(), QuarantineSHA256: r.QuarantineSHA256, RetainedDiskMiB: r.RetainedDiskMiB, RetiredAt: r.CompletedAt}
}
func (e TransitionAmbiguousExecution) AcceptsResult(r TransitionAmbiguousResult) bool {
	return e.Valid() && r.ValidFor(e.Command) && ((e.Preparation.ExistingResultSHA256 != "" && e.Preparation.ExistingResultSHA256 == r.SHA256()) || (e.Preparation.ExistingResultSHA256 == "" && e.Preparation == r.Preparation))
}

type transitionAmbiguousPlan struct {
	Version         int                        `json:"version"`
	Command         TransitionAmbiguousCommand `json:"command"`
	Objects         []resumeRetirementObject   `json:"objects"`
	RetainedDiskMiB int64                      `json:"retained_disk_mib"`
}
