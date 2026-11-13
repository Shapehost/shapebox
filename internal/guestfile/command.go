// Package guestfile defines bounded guest-owned file operations. It never maps
// a requested name to a host filesystem path or grants execution authority.
package guestfile

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"time"
)

const MaxFileBytes = 32 << 10
const MaxEnvelopeBytes = 60 << 10
const Workspace = "/data/workspace"
const Capability = "file-v1"
const ActionPut = "put"
const ActionGet = "get"
const CommandLifetime = 5 * time.Minute
const ResultLifetime = 15 * time.Minute
const MaxTimeoutMS = 30000

var ErrInvalid = errors.New("invalid guest file contract")
var identifier = regexp.MustCompile(`^[0-9a-f]{32}$`)
var digest = regexp.MustCompile(`^[0-9a-f]{64}$`)
var node = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)
var basename = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// Command is immutable. Put is create-only; get captures one bounded byte result,
// not a filesystem/application-consistent snapshot. No caller UID, mode or path.
type Command struct {
	Version              int       `json:"version"`
	FileID               string    `json:"file_id"`
	ProjectID            string    `json:"project_id"`
	MachineID            string    `json:"machine_id"`
	AssignmentID         string    `json:"assignment_id"`
	StartOperationID     string    `json:"start_operation_id"`
	StartCommandSHA256   string    `json:"start_command_sha256"`
	NodeID               string    `json:"node_id"`
	NodeGenerationSHA256 string    `json:"node_generation_sha256"`
	MachineGeneration    int64     `json:"machine_generation"`
	AssignmentEpoch      int64     `json:"assignment_epoch"`
	Action               string    `json:"action"`
	Name                 string    `json:"name"`
	Size                 int       `json:"size"`
	ContentSHA256        string    `json:"content_sha256,omitempty"`
	Data                 []byte    `json:"data,omitempty"`
	TimeoutMS            int       `json:"timeout_ms"`
	IssuedAt             time.Time `json:"issued_at"`
	ExpiresAt            time.Time `json:"expires_at"`
}

func ContentHash(data []byte) string { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }
func ValidName(name string) bool     { return basename.MatchString(name) }
func (c Command) Validate() error {
	if c.Version != 1 || !identifier.MatchString(c.FileID) || !identifier.MatchString(c.ProjectID) || !identifier.MatchString(c.MachineID) || !identifier.MatchString(c.AssignmentID) || !identifier.MatchString(c.StartOperationID) || !digest.MatchString(c.StartCommandSHA256) || !node.MatchString(c.NodeID) || !digest.MatchString(c.NodeGenerationSHA256) || c.MachineGeneration < 1 || c.AssignmentEpoch < 1 || !ValidName(c.Name) || c.TimeoutMS < 1 || c.TimeoutMS > MaxTimeoutMS || c.IssuedAt.IsZero() || !c.ExpiresAt.After(c.IssuedAt) || c.ExpiresAt.Sub(c.IssuedAt) > CommandLifetime {
		return ErrInvalid
	}
	if len(c.Data) > MaxFileBytes || c.Size < 0 || c.Size > MaxFileBytes {
		return ErrInvalid
	}
	switch c.Action {
	case ActionPut:
		if c.Size != len(c.Data) || !digest.MatchString(c.ContentSHA256) || c.ContentSHA256 != ContentHash(c.Data) {
			return ErrInvalid
		}
	case ActionGet:
		if c.Size != 0 || len(c.Data) != 0 || c.ContentSHA256 != "" {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	raw, e := json.Marshal(c)
	if e != nil || len(raw) > MaxEnvelopeBytes {
		return ErrInvalid
	}
	return nil
}

// Canonical normalizes UTC timestamps and empty payload representation; it does
// not mutate caller storage. Every authority/resource/request field is hashed.
func (c Command) Canonical() ([]byte, error) {
	if e := c.Validate(); e != nil {
		return nil, e
	}
	c.IssuedAt = c.IssuedAt.UTC()
	c.ExpiresAt = c.ExpiresAt.UTC()
	if len(c.Data) == 0 {
		c.Data = nil
	}
	raw, e := json.Marshal(c)
	if e != nil || len(raw) > MaxEnvelopeBytes {
		return nil, ErrInvalid
	}
	return raw, nil
}
func (c Command) SHA256() (string, error) {
	raw, e := c.Canonical()
	if e != nil {
		return "", e
	}
	return ContentHash(raw), nil
}

// ValidateAt is for a new attempt. Existing IDs must first resolve immutable
// history: expiration never authorizes a second read or file creation.
func (c Command) ValidateAt(now time.Time) error {
	if e := c.Validate(); e != nil {
		return e
	}
	if now.IsZero() || !now.Before(c.ExpiresAt) || c.IssuedAt.After(now.Add(5*time.Second)) {
		return ErrInvalid
	}
	return nil
}
func (c Command) PayloadExpiresAt() time.Time { return c.ExpiresAt.Add(ResultLifetime) }

type Result struct {
	Version       int    `json:"version"`
	FileID        string `json:"file_id"`
	CommandSHA256 string `json:"command_sha256"`
	Status        string `json:"status"`
	Size          int    `json:"size"`
	ContentSHA256 string `json:"content_sha256,omitempty"`
	Data          []byte `json:"data,omitempty"`
	// StartedAt is the durable attempt boundary, not proof of file publication.
	StartedAt   time.Time `json:"started_at"`
	CompletedAt time.Time `json:"completed_at"`
	ErrorCode   string    `json:"error_code,omitempty"`
}

func (r Result) ValidateFor(c Command) error {
	hash, e := c.SHA256()
	if e != nil {
		return e
	}
	if r.Version != 1 || r.FileID != c.FileID || r.CommandSHA256 != hash || r.CompletedAt.IsZero() || (!r.StartedAt.IsZero() && r.CompletedAt.Before(r.StartedAt)) || len(r.Data) > MaxFileBytes || r.Size < 0 || r.Size > MaxFileBytes {
		return ErrInvalid
	}
	switch r.Status {
	case "completed":
		if r.StartedAt.IsZero() || r.ErrorCode != "" || !digest.MatchString(r.ContentSHA256) {
			return ErrInvalid
		}
		if c.Action == ActionPut {
			if len(r.Data) != 0 || r.Size != c.Size || r.ContentSHA256 != c.ContentSHA256 {
				return ErrInvalid
			}
		} else if r.Size != len(r.Data) || r.ContentSHA256 != ContentHash(r.Data) {
			return ErrInvalid
		}
	case "unknown", "rejected":
		if r.Size != 0 || r.ContentSHA256 != "" || len(r.Data) != 0 {
			return ErrInvalid
		}
		switch r.ErrorCode {
		case "transport_lost", "intent_without_result", "outcome_unknown", "interrupted", "result_expired", "invalid_command", "unauthorized", "runtime_unavailable", "generation_mismatch", "busy", "transport_failed", "already_exists", "not_found", "not_regular", "unsafe_path", "too_large", "io_failed", "no_space", "timed_out", "canceled", "conflict":
		default:
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	raw, e := json.Marshal(r)
	if e != nil || len(raw) > MaxEnvelopeBytes {
		return ErrInvalid
	}
	return nil
}
