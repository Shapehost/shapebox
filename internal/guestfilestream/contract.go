// Package guestfilestream defines metadata-only, bounded guest file transfers.
// It neither authenticates callers nor exposes a listener. Host integration must
// validate current authority separately for preparation, bytes and publication.
package guestfilestream

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/guestfile"
	"regexp"
	"time"
)

const (
	Version                = 2
	MaxFileBytes     int64 = 64 << 20
	MaxChunkBytes          = 64 << 10
	MaxMetadataBytes       = 16 << 10
	MaxTransfers           = 1024
	MaxLifetime            = 10 * time.Minute
	Retention              = 15 * time.Minute
	ActionPut              = "put"
	ActionGet              = "get"
)

var ErrInvalid = errors.New("invalid guest file stream")
var ErrConflict = errors.New("guest file stream conflict")
var ErrUncertain = errors.New("guest file stream requires recovery")
var ErrCapacity = errors.New("guest file stream capacity held")

// ErrTargetExists reports a PUT whose publish the guest definitively refused
// because its name already exists in the workspace (BRW-83). Nothing was
// published; the transfer is released with a Receipt whose Failure is
// FailureTargetExists.
var ErrTargetExists = errors.New("guest file stream publish target exists")

// FailureTargetExists is the only Receipt.Failure value: a definitive publish
// refusal (see ErrTargetExists).
const FailureTargetExists = "target_exists"

var idPattern = regexp.MustCompile(`^[a-f0-9]{32}$`)
var digestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
var nodePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)
var bootPattern = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

type Runtime struct {
	GuestBootID          string `json:"guest_boot_id"`
	AgentEpoch           string `json:"agent_epoch"`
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
type Command struct {
	Version int `json:"version"`
	Runtime
	TransferID    string    `json:"transfer_id"`
	Action        string    `json:"action"`
	Name          string    `json:"name"`
	Size          int64     `json:"size"`
	MaxBytes      int64     `json:"max_bytes"`
	ContentSHA256 string    `json:"content_sha256,omitempty"`
	IssuedAt      time.Time `json:"issued_at"`
	ExpiresAt     time.Time `json:"expires_at"`
}

func (c Command) Validate() error {
	if c.Version != Version || !bootPattern.MatchString(c.GuestBootID) || !idPattern.MatchString(c.AgentEpoch) || !idPattern.MatchString(c.TransferID) || !idPattern.MatchString(c.ProjectID) || !idPattern.MatchString(c.MachineID) || !idPattern.MatchString(c.AssignmentID) || !idPattern.MatchString(c.StartOperationID) || !digestPattern.MatchString(c.StartCommandSHA256) || !nodePattern.MatchString(c.NodeID) || !digestPattern.MatchString(c.NodeGenerationSHA256) || c.MachineGeneration < 1 || c.AssignmentEpoch < 1 || !guestfile.ValidName(c.Name) || c.IssuedAt.IsZero() || c.IssuedAt.Location() != time.UTC || c.ExpiresAt.Location() != time.UTC || !c.ExpiresAt.After(c.IssuedAt) || c.ExpiresAt.Sub(c.IssuedAt) > MaxLifetime {
		return ErrInvalid
	}
	switch c.Action {
	case ActionPut:
		if c.Size < 0 || c.Size > MaxFileBytes || c.MaxBytes != 0 || !digestPattern.MatchString(c.ContentSHA256) {
			return ErrInvalid
		}
	case ActionGet:
		if c.Size != 0 || c.ContentSHA256 != "" || c.MaxBytes < 1 || c.MaxBytes > MaxFileBytes {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	return nil
}
func (c Command) ValidateAt(now time.Time) error {
	if now.IsZero() || c.Validate() != nil || !c.ExpiresAt.After(now) || c.IssuedAt.After(now.Add(5*time.Second)) {
		return ErrInvalid
	}
	return nil
}
func digest(v any) (string, error) {
	b, e := json.Marshal(v)
	if e != nil || len(b) > MaxMetadataBytes {
		return "", ErrInvalid
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:]), nil
}
func (c Command) SHA256() (string, error) {
	if e := c.Validate(); e != nil {
		return "", e
	}
	return digest(c)
}

type Descriptor struct {
	Version       int    `json:"version"`
	TransferID    string `json:"transfer_id"`
	CommandSHA256 string `json:"command_sha256"`
	Size          int64  `json:"size"`
	ContentSHA256 string `json:"content_sha256"`
}

func (d Descriptor) ValidFor(c Command) bool {
	h, e := c.SHA256()
	return e == nil && d.Version == Version && d.TransferID == c.TransferID && d.CommandSHA256 == h && d.Size >= 0 && d.Size <= MaxFileBytes && digestPattern.MatchString(d.ContentSHA256) && ((c.Action == ActionPut && d.Size == c.Size && d.ContentSHA256 == c.ContentSHA256) || (c.Action == ActionGet && d.Size <= c.MaxBytes))
}
func (d Descriptor) SHA256() (string, error) {
	if d.Version != Version || !idPattern.MatchString(d.TransferID) || !digestPattern.MatchString(d.CommandSHA256) || d.Size < 0 || d.Size > MaxFileBytes || !digestPattern.MatchString(d.ContentSHA256) {
		return "", ErrInvalid
	}
	return digest(d)
}

type Receipt struct {
	Version          int       `json:"version"`
	TransferID       string    `json:"transfer_id"`
	CommandSHA256    string    `json:"command_sha256"`
	DescriptorSHA256 string    `json:"descriptor_sha256,omitempty"`
	State            string    `json:"state"`
	CompletedAt      time.Time `json:"completed_at"`
	// Failure is set only on the "released" receipt of a PUT whose publish
	// was definitively refused (FailureTargetExists): the descriptor's bytes
	// were never published and the staged payload is gone.
	Failure string `json:"failure,omitempty"`
}

func (r Receipt) ValidFor(c Command) bool {
	h, e := c.SHA256()
	return e == nil && r.Version == Version && r.TransferID == c.TransferID && r.CommandSHA256 == h && !r.CompletedAt.IsZero() && r.CompletedAt.Location() == time.UTC && ((r.State == "committed" && c.Action == ActionPut) || (r.State == "streamed" && c.Action == ActionGet) || r.State == "released") && ((r.State == "released" && r.DescriptorSHA256 == "") || digestPattern.MatchString(r.DescriptorSHA256)) && (r.Failure == "" || r.Failure == FailureTargetExists && r.State == "released" && c.Action == ActionPut && digestPattern.MatchString(r.DescriptorSHA256))
}

type Status struct {
	Command    Command     `json:"command"`
	State      string      `json:"state"`
	Descriptor *Descriptor `json:"descriptor,omitempty"`
	Receipt    *Receipt    `json:"receipt,omitempty"`
}

// ValidFor binds compact control replies, including the expected PUT descriptor
// in reserved state (which does not claim bytes have arrived).
func (s Status) ValidFor(c Command) bool {
	h, e := c.SHA256()
	other, x := s.Command.SHA256()
	if e != nil || x != nil || h != other {
		return false
	}
	if s.Descriptor != nil && !s.Descriptor.ValidFor(c) {
		return false
	}
	if s.Receipt != nil {
		if !s.Receipt.ValidFor(c) {
			return false
		}
		if s.Descriptor != nil {
			dh, _ := s.Descriptor.SHA256()
			if s.Receipt.DescriptorSHA256 != dh {
				return false
			}
		} else if s.Receipt.DescriptorSHA256 != "" {
			return false
		}
	}
	switch s.State {
	case "absent", "intent", "allocated", "uncertain", "releasing":
		return s.Receipt == nil
	case "reserved":
		return c.Action == ActionPut && s.Descriptor != nil && s.Receipt == nil
	case "prepared":
		return s.Descriptor != nil && s.Receipt == nil
	case "committed":
		return c.Action == ActionPut && s.Descriptor != nil && s.Receipt != nil && s.Receipt.State == s.State
	case "streamed":
		return c.Action == ActionGet && s.Descriptor != nil && s.Receipt != nil && s.Receipt.State == s.State
	case "released":
		return s.Receipt != nil && s.Receipt.State == s.State
	default:
		return false
	}
}
