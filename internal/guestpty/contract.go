// Package guestpty defines bounded guest-owned terminal sessions. It grants no
// host authority and does not promise process adoption after an agent restart.
package guestpty

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
)

const (
	Version          = 1
	MaxSessions      = 4
	MaxOutputBytes   = 1 << 20
	MaxReadBytes     = 16 << 10
	MaxInputBytes    = 4 << 10
	MaxGeometry      = 512
	MaxIdleTimeoutMS = 15 * 60 * 1000
	MaxLifetimeMS    = 60 * 60 * 1000
	MaxEnvelopeBytes = 60 << 10
	Capability       = "pty-v1"
)

var ErrInvalid = errors.New("invalid guest PTY contract")
var idPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
var hashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var nodePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)

type Identity struct {
	SessionID            string `json:"session_id"`
	OpenID               string `json:"open_id"`
	ProjectID            string `json:"project_id"`
	MachineID            string `json:"machine_id"`
	AssignmentID         string `json:"assignment_id"`
	StartOperationID     string `json:"start_operation_id"`
	StartCommandSHA256   string `json:"start_command_sha256"`
	NodeID               string `json:"node_id"`
	NodeGenerationSHA256 string `json:"node_generation_sha256"`
	MachineGeneration    int64  `json:"machine_generation"`
	AssignmentEpoch      int64  `json:"assignment_epoch"`
	AgentEpoch           string `json:"agent_epoch"`
}

func (i Identity) Validate() error {
	for _, s := range []string{i.SessionID, i.OpenID, i.ProjectID, i.MachineID, i.AssignmentID, i.StartOperationID, i.AgentEpoch} {
		if !idPattern.MatchString(s) {
			return ErrInvalid
		}
	}
	if !hashPattern.MatchString(i.StartCommandSHA256) || !hashPattern.MatchString(i.NodeGenerationSHA256) || !nodePattern.MatchString(i.NodeID) || i.MachineGeneration < 1 || i.AssignmentEpoch < 1 {
		return ErrInvalid
	}
	return nil
}

type OpenSpec struct {
	Rows          int `json:"rows"`
	Cols          int `json:"cols"`
	IdleTimeoutMS int `json:"idle_timeout_ms"`
	MaxLifetimeMS int `json:"max_lifetime_ms"`
}

func (s OpenSpec) Validate() error {
	if !geometry(s.Rows, s.Cols) || s.IdleTimeoutMS < 1000 || s.IdleTimeoutMS > MaxIdleTimeoutMS || s.MaxLifetimeMS < 1000 || s.MaxLifetimeMS > MaxLifetimeMS || s.IdleTimeoutMS > s.MaxLifetimeMS {
		return ErrInvalid
	}
	return nil
}
func geometry(rows, cols int) bool {
	return rows >= 1 && rows <= MaxGeometry && cols >= 1 && cols <= MaxGeometry
}

// Request offsets count raw output bytes. An unavailable retained offset must
// produce gap, never a silent cursor reset. Input sequence zero is invalid.
type Request struct {
	Version     int       `json:"version"`
	Op          string    `json:"op"`
	Identity    Identity  `json:"identity"`
	Open        *OpenSpec `json:"open,omitempty"`
	Cursor      uint64    `json:"cursor,omitempty"`
	MaxBytes    int       `json:"max_bytes,omitempty"`
	WriterLease string    `json:"writer_lease,omitempty"`
	Sequence    uint64    `json:"sequence,omitempty"`
	Data        []byte    `json:"data,omitempty"`
	Rows        int       `json:"rows,omitempty"`
	Cols        int       `json:"cols,omitempty"`
}

func (r Request) Validate() error {
	if r.Version != Version || r.Identity.Validate() != nil || len(r.Data) > MaxInputBytes {
		return ErrInvalid
	}
	switch r.Op {
	case "open":
		if r.Open == nil || r.Open.Validate() != nil || r.Cursor != 0 || r.MaxBytes != 0 || r.WriterLease != "" || r.Sequence != 0 || len(r.Data) != 0 || r.Rows != 0 || r.Cols != 0 {
			return ErrInvalid
		}
	case "read":
		if r.Open != nil || r.MaxBytes < 1 || r.MaxBytes > MaxReadBytes || r.WriterLease != "" || r.Sequence != 0 || len(r.Data) != 0 || r.Rows != 0 || r.Cols != 0 {
			return ErrInvalid
		}
	case "input":
		if r.Open != nil || r.Cursor != 0 || r.MaxBytes != 0 || !idPattern.MatchString(r.WriterLease) || r.Sequence == 0 || len(r.Data) == 0 || r.Rows != 0 || r.Cols != 0 {
			return ErrInvalid
		}
	case "resize":
		if r.Open != nil || r.Cursor != 0 || r.MaxBytes != 0 || !idPattern.MatchString(r.WriterLease) || r.Sequence == 0 || len(r.Data) != 0 || !geometry(r.Rows, r.Cols) {
			return ErrInvalid
		}
	case "inspect", "close":
		if r.Open != nil || r.Cursor != 0 || r.MaxBytes != 0 || r.WriterLease != "" || r.Sequence != 0 || len(r.Data) != 0 || r.Rows != 0 || r.Cols != 0 {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	b, e := json.Marshal(r)
	if e != nil || len(b) > MaxEnvelopeBytes {
		return ErrInvalid
	}
	return nil
}
func (r Request) Canonical() ([]byte, error) {
	if e := r.Validate(); e != nil {
		return nil, e
	}
	r.Data = append([]byte(nil), r.Data...)
	return json.Marshal(r)
}
func (r Request) SHA256() (string, error) {
	b, e := r.Canonical()
	if e != nil {
		return "", e
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:]), nil
}

// Result contains private terminal bytes. They must never enter generic logs or
// durable control-plane events. WriterLease is a guest session capability.
type Result struct {
	Version       int    `json:"version"`
	SessionID     string `json:"session_id"`
	AgentEpoch    string `json:"agent_epoch"`
	RequestSHA256 string `json:"request_sha256"`
	Status        string `json:"status"`
	ErrorCode     string `json:"error_code,omitempty"`
	WriterLease   string `json:"writer_lease,omitempty"`
	NextSequence  uint64 `json:"next_sequence,omitempty"`
	FirstOffset   uint64 `json:"first_offset"`
	// Read success: cursor after delivered bytes. Inspect/open: retained tail.
	// Gap: oldest retained offset, equal to FirstOffset.
	NextOffset uint64 `json:"next_offset"`
	Data       []byte `json:"data,omitempty"`
	Rows       int    `json:"rows,omitempty"`
	Cols       int    `json:"cols,omitempty"`
	ExitCode   *int   `json:"exit_code,omitempty"`
	Closed     bool   `json:"closed,omitempty"`
}

func errorCode(s string) bool {
	switch s {
	case "invalid_request", "stale_epoch", "not_found", "conflict", "busy", "session_limit", "expired", "sequence_too_old", "sequence_gap", "lease_mismatch", "output_gap", "io_failed", "interrupted", "outcome_unknown":
		return true
	}
	return false
}
func (r Result) ValidateFor(q Request) error {
	h, e := q.SHA256()
	if e != nil || r.Version != Version || r.SessionID != q.Identity.SessionID || r.AgentEpoch != q.Identity.AgentEpoch || r.RequestSHA256 != h || len(r.Data) > MaxReadBytes || r.FirstOffset > r.NextOffset {
		return ErrInvalid
	}
	if r.WriterLease != "" && (!idPattern.MatchString(r.WriterLease) || q.Op != "open") {
		return ErrInvalid
	}
	if (r.Rows != 0 || r.Cols != 0) && !geometry(r.Rows, r.Cols) {
		return ErrInvalid
	}
	switch r.Status {
	case "running":
		if r.ErrorCode != "" || r.ExitCode != nil || r.Closed {
			return ErrInvalid
		}
	case "exited":
		if r.ErrorCode != "" || r.ExitCode == nil {
			return ErrInvalid
		}
	case "closed":
		if r.ErrorCode != "" || !r.Closed || r.ExitCode != nil {
			return ErrInvalid
		}
	case "gap":
		// An ended session can lose old output. Only a subsequent ended
		// read can report the exit status after this cursor adjustment.
		if q.Op != "read" || r.ExitCode != nil || r.ErrorCode != "output_gap" || len(r.Data) != 0 || q.Cursor >= r.FirstOffset || r.NextOffset != r.FirstOffset {
			return ErrInvalid
		}
	case "unknown", "rejected":
		if !errorCode(r.ErrorCode) || len(r.Data) != 0 || r.WriterLease != "" || r.Rows != 0 || r.Cols != 0 || r.ExitCode != nil || r.Closed || r.NextSequence != 0 || r.FirstOffset != 0 || r.NextOffset != 0 {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	if q.Op == "read" && (r.Status == "running" || r.Status == "exited" || r.Status == "closed") {
		if q.Cursor < r.FirstOffset || uint64(len(r.Data)) > ^uint64(0)-q.Cursor || r.NextOffset != q.Cursor+uint64(len(r.Data)) {
			return ErrInvalid
		}
	}
	if len(r.Data) > 0 {
		if q.Op != "read" || len(r.Data) > q.MaxBytes || q.Cursor < r.FirstOffset || q.Cursor > r.NextOffset || uint64(len(r.Data)) > r.NextOffset-q.Cursor {
			return ErrInvalid
		}
	}
	b, e := json.Marshal(r)
	if e != nil || len(b) > MaxEnvelopeBytes {
		return ErrInvalid
	}
	return nil
}
