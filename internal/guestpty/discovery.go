package guestpty

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// Discovery binds an epoch lookup to the complete trusted runtime identity.
// The caller cannot know the guest agent epoch before discovery; this envelope
// therefore has no session/open identity or caller-supplied epoch.
type Discovery struct {
	Version              int    `json:"version"`
	ProjectID            string `json:"project_id"`
	MachineID            string `json:"machine_id"`
	AssignmentID         string `json:"assignment_id"`
	StartOperationID     string `json:"start_operation_id"`
	StartCommandSHA256   string `json:"start_command_sha256"`
	NodeID               string `json:"node_id"`
	NodeGenerationSHA256 string `json:"node_generation_sha256"`
	MachineGeneration    int64  `json:"machine_generation"`
	AssignmentEpoch      int64  `json:"assignment_epoch"`
}

func (d Discovery) Validate() error {
	if d.Version != Version {
		return ErrInvalid
	}
	for _, id := range []string{d.ProjectID, d.MachineID, d.AssignmentID, d.StartOperationID} {
		if !idPattern.MatchString(id) {
			return ErrInvalid
		}
	}
	if !hashPattern.MatchString(d.StartCommandSHA256) || !nodePattern.MatchString(d.NodeID) || !hashPattern.MatchString(d.NodeGenerationSHA256) || d.MachineGeneration < 1 || d.AssignmentEpoch < 1 {
		return ErrInvalid
	}
	return nil
}
func (d Discovery) Canonical() ([]byte, error) {
	if err := d.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(d)
}
func (d Discovery) SHA256() (string, error) {
	raw, err := d.Canonical()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

type DiscoveryResult struct {
	Version       int    `json:"version"`
	RequestSHA256 string `json:"request_sha256"`
	AgentEpoch    string `json:"agent_epoch"`
	Capability    string `json:"capability"`
}

func (r DiscoveryResult) ValidateFor(d Discovery) error {
	hash, err := d.SHA256()
	if err != nil || r.Version != Version || r.RequestSHA256 != hash || !idPattern.MatchString(r.AgentEpoch) || r.Capability != Capability {
		return ErrInvalid
	}
	return nil
}
