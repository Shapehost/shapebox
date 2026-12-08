package hostruntime

import (
	"github.com/shapehost/shapebox/internal/checkpoint"
	"time"
)

// TransitionAmbiguousCommand contains the exact durable execution authority and
// prepared record. The executor must match the grant hash and expiry against its
// protected pre-spawn journal. Expiry is not itself proof of process absence.
type TransitionAmbiguousCommand struct {
	Version                 int                            `json:"version"`
	OperationID             string                         `json:"operation_id"`
	Execution               TransitionResumeExecution      `json:"execution"`
	ExecutionGrantSHA256    string                         `json:"execution_grant_sha256"`
	ExecutionGrantExpiresAt time.Time                      `json:"execution_grant_expires_at"`
	ExpectedOwnership       checkpoint.TransitionOwnership `json:"expected_ownership"`
	Prepared                PersistentOwnership            `json:"prepared"`
	IssuedAt                time.Time                      `json:"issued_at"`
}

func (c TransitionAmbiguousCommand) Valid() bool {
	r, o, p := c.Execution.Request.Command, c.ExpectedOwnership, c.Prepared
	return c.Version == 1 && c.Execution.Valid() && digestPattern.MatchString(c.ExecutionGrantSHA256) && checkpointTime(c.ExecutionGrantExpiresAt) && !c.ExecutionGrantExpiresAt.After(c.Execution.Preparation.ExpiresAt) && c.ExecutionGrantExpiresAt.After(c.Execution.Preparation.PreparedAt) && checkpointTime(c.IssuedAt) && !c.IssuedAt.Before(c.ExecutionGrantExpiresAt) && o.ValidFor(r.Manifest) && o.Phase == "transition_claimed" && o.Resume == r.validResumeIdentity() && o.Transition == r.Proof && checkpoint.OwnershipSHA256(o.PriorOwnership) == checkpoint.OwnershipSHA256(r.PriorOwnership) && transitionOperationDistinct(c.OperationID, r, o) && p.Validate() == nil && p.OperationID == r.Identity.OperationID && p.CommandSHA256 == r.digest() && p.ProfileSHA256 == r.ProfileSHA256 && p.RuntimeProfileSHA256 == r.Manifest.Resources.SHA256() && p.BootID == r.CurrentCompatibility.HostBootID && p.NetworkMode == r.Manifest.Source.NetworkMode && !p.PreparedAtUTC.Before(c.Execution.Preparation.PreparedAt) && p.PreparedAtUTC.Before(c.ExecutionGrantExpiresAt) && checkpointPrelaunchBounded(c)
}
func (c TransitionAmbiguousCommand) SHA256() string {
	if !c.Valid() {
		return ""
	}
	return c.digest()
}

// digest is SHA256 for a command the caller has already validated. Every
// enclosing ambiguous/disposal DTO embeds this command; validating it again for
// each derived digest multiplied the cost at every nesting level.
func (c TransitionAmbiguousCommand) digest() string {
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-ambiguous-command/v1", c)
}

// TransitionAmbiguousAbsence is observed under the exclusive lifecycle fence.
// Both the pinned retained cgroup subtree and the full owned process inventory
// must be empty. No PID or exit status is fabricated for the unknown child.
type TransitionAmbiguousAbsence struct {
	Version                 int             `json:"version"`
	CommandSHA256           string          `json:"command_sha256"`
	PreparedSHA256          string          `json:"prepared_sha256"`
	Cgroup                  ObjectIdentity  `json:"cgroup"`
	Helper                  ProcessIdentity `json:"helper"`
	HelperAbsent            bool            `json:"helper_absent"`
	CgroupSubtreeEmpty      bool            `json:"cgroup_subtree_empty"`
	OwnedProcessesAbsent    bool            `json:"owned_processes_absent"`
	ProcessInventorySHA256  string          `json:"process_inventory_sha256"`
	ResourceInventorySHA256 string          `json:"resource_inventory_sha256"`
	ObservedAt              time.Time       `json:"observed_at"`
}

func (a TransitionAmbiguousAbsence) ValidFor(c TransitionAmbiguousCommand) bool {
	return c.Valid() && a.validForValid(c, c.digest())
}

// validForValid is ValidFor for a validated command whose digest is commandSHA.
func (a TransitionAmbiguousAbsence) validForValid(c TransitionAmbiguousCommand, commandSHA string) bool {
	pin, err := c.Prepared.SHA256()
	return err == nil && a.Version == 1 && a.CommandSHA256 == commandSHA && a.PreparedSHA256 == pin && a.Cgroup == c.Prepared.Cgroup && a.Helper == c.Prepared.Helper && a.HelperAbsent && a.CgroupSubtreeEmpty && a.OwnedProcessesAbsent && digestPattern.MatchString(a.ProcessInventorySHA256) && digestPattern.MatchString(a.ResourceInventorySHA256) && checkpointTime(a.ObservedAt) && !a.ObservedAt.Before(c.IssuedAt)
}
func (a TransitionAmbiguousAbsence) SHA256() string {
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-ambiguous-absence/v1", a)
}
