// Package machines admits pending machine assignments; it never dispatches runtimes.
package machines

import (
	"database/sql"
	"errors"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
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
}

func NewStore(db *sql.DB) *Store { return &Store{db: db} }

type Capacity struct {
	VCPUs       int64 `json:"vcpus"`
	MemoryMiB   int64 `json:"memory_mib"`
	DiskMiB     int64 `json:"disk_mib"`
	Maintenance bool  `json:"maintenance"`
}
type Quota struct {
	Pool      string `json:"pool"`
	Machines  int64  `json:"machines"`
	VCPUs     int64  `json:"vcpus"`
	MemoryMiB int64  `json:"memory_mib"`
	DiskMiB   int64  `json:"disk_mib"`
}
type TemplateSpec struct {
	NetworkMode      string `json:"network_mode,omitempty"`
	Name             string `json:"name"`
	Pool             string `json:"pool"`
	ArtifactPolicyID string `json:"artifact_policy_id"`
	VCPUs            int64  `json:"vcpus"`
	MemoryMiB        int64  `json:"memory_mib"`
	OverheadMiB      int64  `json:"overhead_mib"`
	DiskMiB          int64  `json:"disk_mib"`
	SnapshotMiB      int64  `json:"snapshot_mib"`
}
type Template struct {
	ID        string       `json:"id"`
	Spec      TemplateSpec `json:"spec"`
	CreatedAt time.Time    `json:"created_at"`
}
type Machine struct {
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
}

func NewStoreWithSigner(db *sql.DB, signer *executiongrant.Signer) *Store {
	return &Store{db: db, signer: signer}
}
