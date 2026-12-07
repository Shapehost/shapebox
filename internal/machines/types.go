// Package machines admits pending machine assignments; it never dispatches runtimes.
package machines

import (
	"database/sql"
	"errors"
	"github.com/ccycv/agents-cloud/internal/androidruntime"
	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/runtimeprofile"
	"time"
)

var ErrInvalid = errors.New("invalid machine request")
var ErrUnauthorized = errors.New("machine access denied")
var ErrConflict = errors.New("machine request conflict")
var ErrQuotaExceeded = errors.New("project quota exceeded or unconfigured")
var ErrNoCapacity = errors.New("no eligible node capacity")

type Store struct {
	db     *sql.DB
	signer *executiongrant.Signer
	// retiredExecutionKeys verify only CP-retained historical grant records
	// after an execution signing key rotation. They never sign or authorize
	// fresh work. See execution_key_rotation.go.
	retiredExecutionKeys []string
	// execJobMaxRuntime is the configured job runtime maximum (0: default).
	execJobMaxRuntime time.Duration
	// sessionRetention keeps ended session records (0: default); see
	// session_retention.go.
	sessionRetention time.Duration
	// collectorHoldersEnforce is publication_collector_holders: "enforce"
	// (SNP-06/SNP-13 S3); false is "off", the default. See
	// publication_credential_holders.go.
	collectorHoldersEnforce bool
	// suspendAbortEnabled is checkpoint_suspend_abort (CKP-105 follow-up
	// S4); false, the default, admits no suspend abort and signs no abort
	// grant. See checkpoint_suspend_abort.go.
	suspendAbortEnabled bool
	// damagePolicy is the CKP-10 periods (nil: the decided defaults); see
	// checkpoint_damage.go.
	damagePolicy *checkpoint.DamagePolicy
}

func NewStore(db *sql.DB) *Store { return &Store{db: db} }

type Capacity struct {
	ResourcePolicySHA256 *string `json:"resource_policy_sha256,omitempty"`
	VCPUs                int64   `json:"vcpus"`
	MemoryMiB            int64   `json:"memory_mib"`
	DiskMiB              int64   `json:"disk_mib"`
	Maintenance          bool    `json:"maintenance"`
}
type Quota struct {
	Pool      string `json:"pool"`
	Machines  int64  `json:"machines"`
	VCPUs     int64  `json:"vcpus"`
	MemoryMiB int64  `json:"memory_mib"`
	DiskMiB   int64  `json:"disk_mib"`
}
type TemplateSpec struct {
	RuntimeProfile       *runtimeprofile.Shape `json:"runtime_profile,omitempty"`
	RuntimeProfileSHA256 string                `json:"runtime_profile_sha256,omitempty"`
	NetworkMode          string                `json:"network_mode,omitempty"`
	Name                 string                `json:"name"`
	Pool                 string                `json:"pool"`
	ArtifactPolicyID     string                `json:"artifact_policy_id"`
	VCPUs                int64                 `json:"vcpus"`
	MemoryMiB            int64                 `json:"memory_mib"`
	OverheadMiB          int64                 `json:"overhead_mib"`
	DiskMiB              int64                 `json:"disk_mib"`
	SnapshotMiB          int64                 `json:"snapshot_mib"`
}
type Template struct {
	AndroidActions bool             `json:"android_actions,omitempty"`
	Android        *AndroidTemplate `json:"android,omitempty"`
	// ForkDisclosure is derived in template discovery (never stored or
	// hashed): what a restore (fork) of this template's machines copies and
	// resets. Optional and additive; older servers omit it.
	ForkDisclosure *androidruntime.ForkDisclosure `json:"fork_disclosure,omitempty"`
	ID             string                         `json:"id"`
	Spec           TemplateSpec                   `json:"spec"`
	CreatedAt      time.Time                      `json:"created_at"`
	// EffectiveNetworkLimits is derived (never stored or hashed): the per-guest
	// limits a restricted-network machine of this template receives, with
	// defaults filled in. Absent for templates without a guest NIC.
	EffectiveNetworkLimits *runtimeprofile.NetworkLimits `json:"effective_network_limits,omitempty"`
}
type Machine struct {
	ColdPending    bool `json:"cold_pending"`
	CheckpointHeld bool `json:"checkpoint_held"`
	// SuspendAbortable is true when a project writer may abort the
	// machine's failed suspend back to running now (CKP-105 follow-up S4):
	// the abort is enabled and the suspend has an abortable observation that
	// has not expired. Derived in List only.
	SuspendAbortable     bool       `json:"suspend_abortable,omitempty"`
	ColdRecovered        bool       `json:"cold_recovered"`
	ColdSourceHeld       bool       `json:"cold_source_held"`
	LifecycleOperationID string     `json:"lifecycle_operation_id,omitempty"`
	CurrentOperationID   string     `json:"current_operation_id"`
	ObservedAt           *time.Time `json:"observed_at,omitempty"`
	ObservedRevision     int64      `json:"observed_revision"`
	RuntimeStartedAt     *time.Time `json:"runtime_started_at,omitempty"`
	RuntimeStoppedAt     *time.Time `json:"runtime_stopped_at,omitempty"`
	RuntimeCurrent       bool       `json:"runtime_current"`
	ID                   string     `json:"id"`
	ProjectID            string     `json:"project_id"`
	TemplateID           string     `json:"template_id"`
	OperationID          string     `json:"operation_id"`
	AssignmentID         string     `json:"assignment_id"`
	NodeID               string     `json:"node_id"`
	NodeGenerationSHA256 string     `json:"node_generation_sha256"`
	Generation           int64      `json:"generation"`
	AssignmentEpoch      int64      `json:"assignment_epoch"`
	DesiredState         string     `json:"desired_state"`
	ObservedState        string     `json:"observed_state"`
	CreatedAt            time.Time  `json:"created_at"`

	// VMMExit is set when the node reported that the current incarnation's
	// VMM is gone, with the helper's typed class (INS-40). It is evidence
	// only: ObservedState, reservations and capacity are unchanged by it,
	// and nothing restarts the machine. Absent otherwise (and on REV_S3).
	VMMExit *MachineVMMExit `json:"vmm_exit,omitempty"`

	// CheckpointDamage is set when the current resume is held on a damage
	// diagnosis or fenced (CKP-10 S2): the class-level reason and the
	// actions the tenant may take. Absent otherwise (and on REV_S3).
	CheckpointDamage *MachineCheckpointDamage `json:"checkpoint_damage,omitempty"`
}

func NewStoreWithSigner(db *sql.DB, signer *executiongrant.Signer) *Store {
	return &Store{db: db, signer: signer}
}

// Legacy absent fields preserve historical command JSON and hashes.
func (s TemplateSpec) ValidRuntimeProfile() bool {
	if s.RuntimeProfile == nil {
		return s.RuntimeProfileSHA256 == ""
	}
	p := *s.RuntimeProfile
	return p.Valid() && s.RuntimeProfileSHA256 == p.SHA256() && s.VCPUs == p.VCPUs && s.MemoryMiB == p.MemoryMiB && s.OverheadMiB == p.OverheadMiB && s.DiskMiB == p.DiskMiB && s.SnapshotMiB == p.SnapshotMiB
}

// EffectiveNetworkLimits returns the applied guest network limits, or nil when
// the template has no guest NIC or an invalid profile.
func (s TemplateSpec) EffectiveNetworkLimits() *runtimeprofile.NetworkLimits {
	if s.EffectiveNetworkMode() != "restricted_ipv4_egress" {
		return nil
	}
	l := s.EffectiveRuntimeProfile().EffectiveNetworkLimits()
	if !l.Complete() {
		return nil
	}
	return &l
}
func (s TemplateSpec) EffectiveRuntimeProfile() runtimeprofile.Shape {
	if s.RuntimeProfile == nil {
		return runtimeprofile.Legacy()
	}
	return *s.RuntimeProfile
}

// Resource fields must match their immutable effective shape. Qualification is
// checked separately against the selected node's accepted receipt.
func (s TemplateSpec) QualifiedRuntimeProfile() bool {
	p := s.EffectiveRuntimeProfile()
	return s.ValidRuntimeProfile() && p.Valid() && s.VCPUs == p.VCPUs && s.MemoryMiB == p.MemoryMiB && s.OverheadMiB == p.OverheadMiB && s.DiskMiB == p.DiskMiB && s.SnapshotMiB == p.SnapshotMiB
}

// Equal compares immutable values while preserving nil versus explicit profiles.
func (s TemplateSpec) Equal(other TemplateSpec) bool {
	if (s.RuntimeProfile == nil) != (other.RuntimeProfile == nil) {
		return false
	}
	if s.RuntimeProfile != nil && *s.RuntimeProfile != *other.RuntimeProfile {
		return false
	}
	s.RuntimeProfile = nil
	other.RuntimeProfile = nil
	return s == other
}
