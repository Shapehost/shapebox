package hostruntime

import (
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"time"
)

// TransitionTerminalCommand is separately signed authority over one exact v3
// claim. Execution authority and a read-only death observation cannot replace it.
type TransitionLaunchedIdentity struct {
	Runtime        checkpoint.RuntimeIdentity `json:"runtime"`
	PreparedSHA256 string                     `json:"prepared_sha256"`
	LaunchedSHA256 string                     `json:"launched_sha256"`
}

type TransitionTerminalCommand struct {
	NoDelivery          bool                              `json:"no_delivery,omitempty"`
	RepairAuthorization *TransitionExecutionAuthorization `json:"repair_authorization,omitempty"`
	Unacknowledged      *TransitionLaunchedIdentity       `json:"unacknowledged,omitempty"`
	Version             int                               `json:"version"`
	OperationID         string                            `json:"operation_id"`
	Resume              TransitionResumeCommand           `json:"resume"`
	ExpectedOwnership   checkpoint.TransitionOwnership    `json:"expected_ownership"`
	Kind                string                            `json:"kind"`
	IssuedAt            time.Time                         `json:"issued_at"`
}

func (c TransitionTerminalCommand) Valid() bool {
	o, r := c.ExpectedOwnership, c.Resume
	if c.NoDelivery && c.RepairAuthorization == nil {
		return false
	}
	if c.Version != 1 || !r.Valid() || !o.ValidFor(r.Manifest) || o.Resume != r.validResumeIdentity() || o.Transition != r.Proof || checkpoint.OwnershipSHA256(o.PriorOwnership) != checkpoint.OwnershipSHA256(r.PriorOwnership) || !transitionOperationDistinct(c.OperationID, r, o) || !checkpointTime(c.IssuedAt) || c.IssuedAt.Before(r.IssuedAt) || !checkpointPrelaunchBounded(c) {
		return false
	}
	if a := c.RepairAuthorization; a != nil {
		initial := checkpoint.TransitionOwnership{Version: 3, CheckpointID: r.Manifest.CheckpointID, ManifestSHA256: r.ManifestSHA256, Revision: r.PriorOwnership.Revision + 1, Phase: "transition_claimed", PriorOwnership: r.PriorOwnership, Transition: r.Proof, Resume: r.ResumeIdentity()}
		p := a.Grant.Payload
		if c.Kind != "never_launched" || c.Unacknowledged != nil || o.SHA256() != initial.SHA256() || a.Version != 1 || !a.Execution.Valid() || a.Execution.Request.Command.SHA256() != r.SHA256() || a.Grant.Signature == "" || p.Scope != executiongrant.CheckpointTransitionResumeScope || p.CommandSHA256 != a.Execution.SHA256() || p.OperationID != r.Identity.OperationID || p.NodeID != r.Evidence.NodeID || p.NodeGenerationSHA256 != r.Identity.NodeGenerationSHA256 || !p.ExpiresAt.After(p.IssuedAt) || p.IssuedAt.Before(a.Execution.Preparation.PreparedAt) || p.ExpiresAt.After(a.Execution.Preparation.ExpiresAt) || c.IssuedAt.Before(p.ExpiresAt) {
			return false
		}
	}
	switch c.Kind {
	case "dead_exit":
		if o.Phase == "transition_running" {
			return o.Runtime != nil && c.Unacknowledged == nil
		}
		if o.Phase != "transition_claimed" || o.Runtime != nil || c.Unacknowledged == nil {
			return false
		}
		a := c.Unacknowledged
		runtime := a.Runtime
		return digestPattern.MatchString(a.PreparedSHA256) && digestPattern.MatchString(a.LaunchedSHA256) && runtime.OperationID == r.Identity.OperationID && runtime.CommandSHA256 == r.SHA256() && runtime.HostBootID == r.CurrentCompatibility.HostBootID && runtime.PID > 0 && runtime.StartTicks > 0 && runtime.CgroupDevice > 0 && runtime.CgroupInode > 0
	case "never_launched":
		return o.Phase == "transition_claimed" && o.Runtime == nil && c.Unacknowledged == nil
	default:
		return false
	}
}
func (c TransitionTerminalCommand) SHA256() string {
	if !c.Valid() {
		return ""
	}
	return c.digest()
}

// digest is SHA256 for a command the caller has already validated. Each
// enclosing preparation, result and disposal embeds this command; validating
// it again for every derived digest compounded the cost per nesting level.
func (c TransitionTerminalCommand) digest() string {
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-terminal-command/v1", c)
}
func transitionOperationDistinct(id string, r TransitionResumeCommand, o checkpoint.TransitionOwnership) bool {
	if !operationPattern.MatchString(id) {
		return false
	}
	s := r.Manifest.Source
	for _, used := range []string{r.Identity.OperationID, r.PreparationID, r.Proof.TransitionID, s.StartOperationID, s.SuspendOperationID, s.DiskOwnerOperationID, r.Manifest.CheckpointID} {
		if id == used {
			return false
		}
	}
	for _, old := range o.PriorOwnership.RetiredAttempts {
		if id == old.Resume.OperationID {
			return false
		}
	}
	return true
}

type TransitionTerminalPreparationRequest struct {
	Version   int                       `json:"version"`
	Command   TransitionTerminalCommand `json:"command"`
	IssuedAt  time.Time                 `json:"issued_at"`
	ExpiresAt time.Time                 `json:"expires_at"`
}

func (q TransitionTerminalPreparationRequest) Valid() bool {
	return q.Version == 1 && q.Command.Valid() && checkpointTime(q.IssuedAt) && checkpointTime(q.ExpiresAt) && !q.IssuedAt.Before(q.Command.IssuedAt) && q.ExpiresAt.After(q.IssuedAt) && q.ExpiresAt.Sub(q.IssuedAt) <= 10*time.Minute
}
func (q TransitionTerminalPreparationRequest) ValidAt(t time.Time) bool {
	return q.Valid() && !t.Before(q.IssuedAt) && t.Before(q.ExpiresAt)
}
func (q TransitionTerminalPreparationRequest) SHA256() string {
	if !q.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-terminal-prepare/v1", q)
}

// Preparation binds the protected executor inventory to an exclusive helper
// session. A grant must bind this exact hash and cannot exceed its deadline.
type TransitionTerminalPreparation struct {
	Version              int       `json:"version"`
	CommandSHA256        string    `json:"command_sha256"`
	RequestSHA256        string    `json:"request_sha256"`
	SessionID            string    `json:"session_id"`
	InventorySHA256      string    `json:"inventory_sha256"`
	ExistingResultSHA256 string    `json:"existing_result_sha256,omitempty"`
	PreparedAt           time.Time `json:"prepared_at"`
	ExpiresAt            time.Time `json:"expires_at"`
}

func (p TransitionTerminalPreparation) ValidFor(c TransitionTerminalCommand) bool {
	return c.Valid() && p.validForValid(c, c.digest())
}

// validForValid is ValidFor for a validated command whose digest is commandSHA.
func (p TransitionTerminalPreparation) validForValid(c TransitionTerminalCommand, commandSHA string) bool {
	return p.Version == 1 && p.CommandSHA256 == commandSHA && digestPattern.MatchString(p.RequestSHA256) && operationPattern.MatchString(p.SessionID) && digestPattern.MatchString(p.InventorySHA256) && (p.ExistingResultSHA256 == "" || digestPattern.MatchString(p.ExistingResultSHA256)) && checkpointTime(p.PreparedAt) && checkpointTime(p.ExpiresAt) && !p.PreparedAt.Before(c.IssuedAt) && p.ExpiresAt.After(p.PreparedAt) && p.ExpiresAt.Sub(p.PreparedAt) <= 10*time.Minute
}

type TransitionTerminalExecution struct {
	Command     TransitionTerminalCommand     `json:"command"`
	Preparation TransitionTerminalPreparation `json:"preparation"`
}

func (e TransitionTerminalExecution) Valid() bool { return e.Preparation.ValidFor(e.Command) }
func (e TransitionTerminalExecution) SHA256() string {
	if !e.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-terminal-execution/v1", e)
}

type TransitionTerminalResult struct {
	Version          int                           `json:"version"`
	Command          TransitionTerminalCommand     `json:"command"`
	Preparation      TransitionTerminalPreparation `json:"preparation"`
	PreparedSHA256   string                        `json:"prepared_sha256,omitempty"`
	LaunchedSHA256   string                        `json:"launched_sha256,omitempty"`
	Exit             *checkpoint.ExitProof         `json:"exit,omitempty"`
	QuarantineSHA256 string                        `json:"quarantine_sha256,omitempty"`
	RetainedDiskMiB  int64                         `json:"retained_disk_mib"`
	CompletedAt      time.Time                     `json:"completed_at"`
}

func (r TransitionTerminalResult) ValidFor(c TransitionTerminalCommand) bool {
	if !c.Valid() {
		return false
	}
	commandSHA := c.digest()
	return r.Command.SHA256() == commandSHA && r.validForValid(c, commandSHA)
}

// validSelf is ValidFor(r.Command). The embedded command is the bound command,
// so it is validated once; r.Command.SHA256() == c.SHA256() holds trivially.
func (r TransitionTerminalResult) validSelf() bool {
	c := r.Command
	return c.Valid() && r.validForValid(c, c.digest())
}

// validForValid is ValidFor without the command checks: c is valid, its digest
// is commandSHA, and r.Command.SHA256() equals commandSHA.
func (r TransitionTerminalResult) validForValid(c TransitionTerminalCommand, commandSHA string) bool {
	if r.Version != 1 || !r.Preparation.validForValid(c, commandSHA) || !checkpointTime(r.CompletedAt) || r.CompletedAt.Before(r.Preparation.PreparedAt) || !r.CompletedAt.Before(r.Preparation.ExpiresAt) || !checkpointPrelaunchBounded(r) {
		return false
	}
	switch c.Kind {
	case "dead_exit":
		return digestPattern.MatchString(r.PreparedSHA256) && digestPattern.MatchString(r.LaunchedSHA256) && r.Exit != nil && r.Exit.Runtime == c.deadRuntime() && (c.Unacknowledged == nil || (r.PreparedSHA256 == c.Unacknowledged.PreparedSHA256 && r.LaunchedSHA256 == c.Unacknowledged.LaunchedSHA256)) && r.Exit.ExitedAt == r.CompletedAt && r.Exit.ReceiptSHA256 == r.exitReceiptSHA256For(commandSHA) && r.QuarantineSHA256 == "" && r.RetainedDiskMiB == 0
	case "never_launched":
		b := c.Resume.Manifest.Resources
		return r.Exit == nil && r.LaunchedSHA256 == "" && (r.PreparedSHA256 == "" || digestPattern.MatchString(r.PreparedSHA256)) && digestPattern.MatchString(r.QuarantineSHA256) && r.RetainedDiskMiB >= 0 && r.RetainedDiskMiB <= b.MemoryMiB+b.DiskMiB+64
	}
	return false
}
func (r TransitionTerminalResult) exitReceiptSHA256() string {
	return r.exitReceiptSHA256For(r.Command.SHA256())
}

// exitReceiptSHA256For is exitReceiptSHA256 where commandSHA is r.Command.SHA256().
func (r TransitionTerminalResult) exitReceiptSHA256For(commandSHA string) string {
	if r.Exit == nil {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-exit-proof/v1", struct {
		Command, Inventory, Prepared, Launched string
		Runtime                                checkpoint.RuntimeIdentity
		At                                     time.Time
	}{commandSHA, r.Preparation.InventorySHA256, r.PreparedSHA256, r.LaunchedSHA256, r.Exit.Runtime, r.CompletedAt})
}
func (r TransitionTerminalResult) SHA256() string {
	if !r.validSelf() {
		return ""
	}
	return r.digest()
}

// digest is SHA256 for a result already validated against its own command.
func (r TransitionTerminalResult) digest() string {
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-terminal-result/v1", r)
}
func (r TransitionTerminalResult) StoreRetirement() checkpoint.TransitionResumeRetirement {
	if r.Command.Kind != "never_launched" || !r.validSelf() {
		return checkpoint.TransitionResumeRetirement{}
	}
	return r.storeRetirement()
}

// storeRetirement is StoreRetirement for a never-launched result already
// validated against its own command.
func (r TransitionTerminalResult) storeRetirement() checkpoint.TransitionResumeRetirement {
	return checkpoint.TransitionResumeRetirement{Version: 1, ClaimSHA256: r.Command.ExpectedOwnership.ClaimSHA256(), ReceiptSHA256: r.digest(), QuarantineSHA256: r.QuarantineSHA256, RetainedDiskMiB: r.RetainedDiskMiB, RetiredAt: r.CompletedAt}
}

func (c TransitionTerminalCommand) deadRuntime() checkpoint.RuntimeIdentity {
	if c.Unacknowledged != nil {
		return c.Unacknowledged.Runtime
	}
	if c.ExpectedOwnership.Runtime != nil {
		return *c.ExpectedOwnership.Runtime
	}
	return checkpoint.RuntimeIdentity{}
}
func transitionDeadJournalsMatch(c TransitionTerminalCommand, p Profile, prepared PersistentOwnership, launched LaunchedOwnership) bool {
	runtime := c.deadRuntime()
	if !c.Valid() || c.Kind != "dead_exit" || launched.Validate(prepared) != nil || prepared.CommandSHA256 != c.Resume.SHA256() || prepared.ProfileSHA256 != c.Resume.ProfileSHA256 || prepared.RuntimeProfileSHA256 != p.RuntimeShape().SHA256() || prepared.RuntimeUID != p.UID || prepared.RuntimeGID != p.GID || prepared.BootID != runtime.HostBootID || launched.Process.PID != runtime.PID || launched.Process.StartTicks != runtime.StartTicks || prepared.Cgroup.Device != runtime.CgroupDevice || prepared.Cgroup.Inode != runtime.CgroupInode {
		return false
	}
	hash, err := prepared.SHA256()
	return err == nil && (c.Unacknowledged == nil || (hash == c.Unacknowledged.PreparedSHA256 && snapshotHash(launched) == c.Unacknowledged.LaunchedSHA256))
}
