package checkpointpublication

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

var ErrImportIdentity = errors.New("invalid checkpoint import identity")

// ImportBinding is the expected destination of one ordinary cross-host
// import. The caller supplies these pins independently of the sealed record.
type ImportBinding struct {
	CheckpointID          string `json:"checkpoint_id"`
	LocalManifestSHA256   string `json:"local_manifest_sha256"`
	DurableManifestSHA256 string `json:"durable_manifest_sha256"`
	SourceFenceSHA256     string `json:"source_fence_sha256"`
	AttemptID             string `json:"attempt_id"`
	OperationID           string `json:"operation_id"`
	CommandSHA256         string `json:"command_sha256"`
	ProjectID             string `json:"project_id"`
	OwnerOperationID      string `json:"owner_operation_id"`
	SuccessorID           string `json:"successor_id"`
	AssignmentID          string `json:"assignment_id"`
	MachineGeneration     int64  `json:"machine_generation"`
	AssignmentEpoch       int64  `json:"assignment_epoch"`
	NodeID                string `json:"node_id"`
	HostID                string `json:"host_id"`
	HostBootID            string `json:"host_boot_id"`
	NodeGenerationSHA256  string `json:"node_generation_sha256"`
}

// The bounded record is an offline fixture, independent of the source
// manifest and of any on-disk checkpoint.Store format.
type importRecord struct {
	Version  int           `json:"version"`
	Binding  ImportBinding `json:"binding"`
	SealedAt time.Time     `json:"sealed_at"`
}

const maxImportRecordBytes = 4096

// Version 3 is already routed to TransitionOwnership and 4 means
// relinquished. This fixture-only value does not enable a store decoder.
const importFixtureOwnershipVersion = 5

type ImportObservation struct {
	StoreMachineID, StoreOwnerOperationID string
	ClaimOperationID, ClaimCommandSHA256  string
	Target                                ClassMember
	HostBootID, NodeGenerationSHA256      string
	ObservedClass                         Class
}

func freshImportOperation(s checkpoint.Source, id string) bool {
	return acknowledgementID.MatchString(id) && id != s.StartOperationID && id != s.SuspendOperationID && id != s.DiskOwnerOperationID
}

func (b ImportBinding) destination(m checkpoint.Manifest, obs ImportObservation) error {
	s := m.Source
	source := ClassMember{s.NodeID, m.Compatibility.HostID}
	if !source.valid() || !obs.Target.valid() || obs.Target != (ClassMember{b.NodeID, b.HostID}) ||
		!validFenceBoot(b.HostBootID) || !validFenceBoot(m.Compatibility.HostBootID) || obs.HostBootID != b.HostBootID ||
		!publicationDigest.MatchString(b.NodeGenerationSHA256) || obs.NodeGenerationSHA256 != b.NodeGenerationSHA256 {
		return ErrImportIdentity
	}
	if b.NodeID == source.NodeID || b.HostID == source.HostID {
		return ErrSourceHost
	}
	if b.HostBootID == m.Compatibility.HostBootID || b.NodeGenerationSHA256 == s.NodeGenerationSHA256 ||
		b.ProjectID != s.ProjectID || !acknowledgementID.MatchString(b.SuccessorID) || b.SuccessorID == s.MachineID || obs.StoreMachineID != b.SuccessorID ||
		!freshImportOperation(s, b.OwnerOperationID) || obs.StoreOwnerOperationID != b.OwnerOperationID ||
		b.MachineGeneration != s.Generation+1 || b.MachineGeneration > 1024 || b.AssignmentEpoch != 1 ||
		!acknowledgementID.MatchString(b.AssignmentID) || b.AssignmentID == s.AssignmentID ||
		!acknowledgementID.MatchString(b.AttemptID) || !freshImportOperation(s, b.OperationID) ||
		!publicationDigest.MatchString(b.CommandSHA256) || !publicationDigest.MatchString(b.SourceFenceSHA256) {
		return ErrImportIdentity
	}
	return nil
}

func importInputs(e Evidence, b ImportBinding, dcm, local []byte, obs ImportObservation) (Manifest, error) {
	m, err := DecodeManifest(dcm, b.DurableManifestSHA256, e)
	if err != nil {
		return Manifest{}, err
	}
	if b.CheckpointID != m.CheckpointID || b.LocalManifestSHA256 != m.LocalManifestSHA256 ||
		len(local) != m.LocalManifestBytes || sumBytes(local) != m.LocalManifestSHA256 {
		return Manifest{}, ErrImportIdentity
	}
	if err := b.destination(e.Local, obs); err != nil {
		return Manifest{}, err
	}
	if obs.ObservedClass != m.Class {
		return Manifest{}, ErrClassMismatch
	}
	return m, nil
}

func validImportRecord(record []byte, b ImportBinding) bool {
	var got importRecord
	if len(record) > maxImportRecordBytes || json.Unmarshal(record, &got) != nil || got.Version != 1 || got.Binding != b ||
		got.SealedAt.IsZero() || got.SealedAt.Location() != time.UTC {
		return false
	}
	canonical, err := json.Marshal(got)
	if err != nil || !bytes.Equal(record, canonical) {
		return false
	}
	return true
}

// CheckImportedIdentity checks a synthetic sealed record or its first claim
// and running identities. It cannot verify freshness, authenticate a fence,
// consume a marker, change ownership or authorize a launch.
func CheckImportedIdentity(e Evidence, b ImportBinding, dcm, local, record []byte, obs ImportObservation, o checkpoint.Ownership) error {
	if _, err := importInputs(e, b, dcm, local, obs); err != nil {
		return err
	}
	if !validImportRecord(record, b) {
		return ErrImportIdentity
	}
	if o.Version != importFixtureOwnershipVersion || o.CheckpointID != b.CheckpointID || o.ManifestSHA256 != b.LocalManifestSHA256 ||
		o.SourceExit != nil || o.ResumeExit != nil || o.Relinquishment != nil || o.RetiredAttempts != nil {
		return ErrImportIdentity
	}
	if o.Phase == "imported" && o.Revision == 1 && o.Resume == nil && o.Runtime == nil && obs.ClaimOperationID == "" && obs.ClaimCommandSHA256 == "" {
		return nil
	}
	s, r := e.Local.Source, o.Resume
	if r == nil || r.PreviousRetirementSHA256 != "" || !freshImportOperation(s, r.OperationID) ||
		r.OperationID != obs.ClaimOperationID || r.CommandSHA256 != obs.ClaimCommandSHA256 || !publicationDigest.MatchString(r.CommandSHA256) ||
		r.MachineGeneration != b.MachineGeneration || r.AssignmentID != b.AssignmentID || r.AssignmentEpoch != b.AssignmentEpoch ||
		r.NodeGenerationSHA256 != b.NodeGenerationSHA256 {
		return ErrImportIdentity
	}
	if o.Phase == "resume_claimed" && o.Revision == 2 && o.Runtime == nil {
		return nil
	}
	v := o.Runtime
	if o.Phase != "resume_running" || o.Revision != 3 || v == nil || v.HostBootID != b.HostBootID ||
		v.OperationID != r.OperationID || v.CommandSHA256 != r.CommandSHA256 ||
		v.PID <= 1 || v.StartTicks == 0 || v.CgroupDevice == 0 || v.CgroupInode == 0 {
		return ErrImportIdentity
	}
	return nil
}
