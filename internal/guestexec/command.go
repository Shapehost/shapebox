// Package guestexec defines the private, bounded guest execution wire contract.
package guestexec

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/androidops"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const MaxCommandBytes = 32 << 10
const MaxOutputBytes = 16384
const CommandLifetime = 5 * time.Minute
const ResultLifetime = 15 * time.Minute

// Guest identity is fixed policy, never caller-controlled. This is guest root,
// not host root; the jailer retains its separate host identity.
const GuestUID = 0
const GuestGID = 0

var ErrInvalid = errors.New("invalid guest execution contract")
var idPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
var hashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var nodePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)
var envPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

type Command struct {
	Android              *androidops.Request `json:"android,omitempty"`
	AuthSessionID        string              `json:"auth_session_id,omitempty"`
	RequestWindowUnix    int64               `json:"request_window_unix,omitempty"`
	Version              int                 `json:"version"`
	ExecID               string              `json:"exec_id"`
	ProjectID            string              `json:"project_id"`
	MachineID            string              `json:"machine_id"`
	AssignmentID         string              `json:"assignment_id"`
	StartOperationID     string              `json:"start_operation_id"`
	StartCommandSHA256   string              `json:"start_command_sha256"`
	NodeID               string              `json:"node_id"`
	NodeGenerationSHA256 string              `json:"node_generation_sha256"`
	MachineGeneration    int64               `json:"machine_generation"`
	AssignmentEpoch      int64               `json:"assignment_epoch"`
	Argv                 []string            `json:"argv"`
	Env                  []string            `json:"env"`
	Cwd                  string              `json:"cwd"`
	TimeoutMS            int                 `json:"timeout_ms"`
	MaxOutputBytes       int                 `json:"max_output_bytes"`
	IssuedAt             time.Time           `json:"issued_at"`
	ExpiresAt            time.Time           `json:"expires_at"`
}

func validText(s string, max int) bool {
	return len(s) <= max && utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}
func (c Command) Validate() error {
	if c.RequestWindowUnix != 0 && (c.RequestWindowUnix < 1577836800 || c.RequestWindowUnix >= 4102444800 || c.IssuedAt.Before(time.Unix(c.RequestWindowUnix, 0).Add(-30*time.Second)) || c.IssuedAt.After(time.Unix(c.RequestWindowUnix, 0).Add(5*time.Minute))) {
		return ErrInvalid
	}
	if (c.Version != 1 && c.Version != 2) || !idPattern.MatchString(c.ExecID) || !idPattern.MatchString(c.ProjectID) || !idPattern.MatchString(c.MachineID) || !idPattern.MatchString(c.AssignmentID) || !idPattern.MatchString(c.StartOperationID) || !hashPattern.MatchString(c.StartCommandSHA256) || !nodePattern.MatchString(c.NodeID) || !hashPattern.MatchString(c.NodeGenerationSHA256) || c.MachineGeneration < 1 || c.AssignmentEpoch < 1 || c.IssuedAt.IsZero() || !c.ExpiresAt.After(c.IssuedAt) || c.ExpiresAt.Sub(c.IssuedAt) > CommandLifetime {
		return ErrInvalid
	}
	if c.Version == 2 {
		if c.Android == nil || !c.Android.Valid() || c.Android.DeviceID != c.MachineID || !idPattern.MatchString(c.AuthSessionID) || len(c.Argv) != 0 || len(c.Env) != 0 || c.Cwd != "" || c.TimeoutMS != 30000 || c.MaxOutputBytes != MaxOutputBytes {
			return ErrInvalid
		}
		if c.Android.Upload != nil {
			u := c.Android.Upload.Command
			if u.ProjectID != c.ProjectID || u.MachineID != c.MachineID || u.AssignmentID != c.AssignmentID || u.StartOperationID != c.StartOperationID || u.StartCommandSHA256 != c.StartCommandSHA256 || u.NodeID != c.NodeID || u.NodeGenerationSHA256 != c.NodeGenerationSHA256 || u.MachineGeneration != c.MachineGeneration || u.AssignmentEpoch != c.AssignmentEpoch {
				return ErrInvalid
			}
		}
		raw, e := json.Marshal(c)
		if e != nil || len(raw) > MaxCommandBytes {
			return ErrInvalid
		}
		return nil
	}
	if c.Android != nil || c.AuthSessionID != "" {
		return ErrInvalid
	}
	if len(c.Argv) < 1 || len(c.Argv) > 64 || len(c.Env) > 64 || c.TimeoutMS < 1 || c.TimeoutMS > 30000 || c.MaxOutputBytes < 1 || c.MaxOutputBytes > MaxOutputBytes || !validText(c.Cwd, 4096) || !path.IsAbs(c.Cwd) || !path.IsAbs(c.Argv[0]) {
		return ErrInvalid
	}
	for _, arg := range c.Argv {
		if !validText(arg, 4096) {
			return ErrInvalid
		}
	}
	names := map[string]bool{}
	for _, entry := range c.Env {
		name, _, ok := strings.Cut(entry, "=")
		if !ok || !envPattern.MatchString(name) || !validText(entry, 4096) || names[name] {
			return ErrInvalid
		}
		names[name] = true
	}
	raw, e := json.Marshal(c)
	if e != nil || len(raw) > MaxCommandBytes {
		return ErrInvalid
	}
	return nil
}
func (c Command) Canonical() ([]byte, error) {
	if e := c.Validate(); e != nil {
		return nil, e
	}
	c.Env = append([]string{}, c.Env...)
	sort.Strings(c.Env)
	c.IssuedAt = c.IssuedAt.UTC()
	c.ExpiresAt = c.ExpiresAt.UTC()
	raw, e := json.Marshal(c)
	if e != nil || len(raw) > MaxCommandBytes {
		return nil, ErrInvalid
	}
	return raw, nil
}
func (c Command) SHA256() (string, error) {
	raw, e := c.Canonical()
	if e != nil {
		return "", e
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// ValidateAt applies admission freshness separately so expired immutable commands
// can still be hashed to recover an existing result or permanent tombstone.
func (c Command) ValidateAt(now time.Time) error {
	if e := c.Validate(); e != nil {
		return e
	}
	if now.IsZero() || !now.Before(c.ExpiresAt) || c.IssuedAt.After(now.Add(5*time.Second)) {
		return ErrInvalid
	}
	return nil
}

type Result struct {
	RetirementVersion int    `json:"retirement_version,omitempty"`
	Version           int    `json:"version"`
	ExecID            string `json:"exec_id"`
	CommandSHA256     string `json:"command_sha256"`
	Status            string `json:"status"`
	ExitCode          *int   `json:"exit_code,omitempty"`
	TimedOut          bool   `json:"timed_out"`
	Canceled          bool   `json:"canceled"`
	Stdout            []byte `json:"stdout,omitempty"`
	Stderr            []byte `json:"stderr,omitempty"`
	Truncated         bool   `json:"truncated"`
	// StartedAt records the durable attempt, not proof that a process ran.
	StartedAt   time.Time `json:"started_at"`
	CompletedAt time.Time `json:"completed_at"`
	ErrorCode   string    `json:"error_code,omitempty"`
}

func (r Result) ValidateFor(c Command) error {
	if r.RetirementVersion != 0 && (r.RetirementVersion != 1 || c.RequestWindowUnix == 0 || r.Status != "completed") {
		return ErrInvalid
	}
	hash, e := c.SHA256()
	if e != nil {
		return e
	}
	if r.Version != 1 || r.ExecID != c.ExecID || r.CommandSHA256 != hash || r.CompletedAt.IsZero() || (!r.StartedAt.IsZero() && r.CompletedAt.Before(r.StartedAt)) || len(r.Stdout)+len(r.Stderr) > c.MaxOutputBytes {
		return ErrInvalid
	}
	switch r.Status {
	case "completed":
		if c.Android != nil && r.ExitCode != nil && *r.ExitCode == 0 && !r.TimedOut && !r.Canceled && !r.Truncated {
			if _, e := androidops.DecodeResult(r.Stdout, *c.Android, c.ExecID); e != nil {
				return ErrInvalid
			}
		}
		if r.StartedAt.IsZero() || r.ExitCode == nil || *r.ExitCode < -1 || *r.ExitCode > 255 || r.ErrorCode != "" {
			return ErrInvalid
		}
	case "unknown", "rejected":
		if r.ExitCode != nil || r.TimedOut || r.Canceled || r.Truncated || len(r.Stdout) != 0 || len(r.Stderr) != 0 {
			return ErrInvalid
		}
		switch r.ErrorCode {
		case "transport_lost", "intent_without_result", "outcome_unknown", "interrupted", "result_expired", "invalid_command", "unauthorized", "runtime_unavailable", "generation_mismatch", "busy", "transport_failed":
		default:
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	return nil
}
