// Package guestexecjob defines the private, versioned long-running guest
// execution contract shared by the control plane, node agent, local helper and
// guest agent.
//
// A job is started once, then observed and optionally canceled through short,
// independent requests. Nothing about a running job depends on a long-lived
// connection: every control-plane, node, helper and guest hop is a bounded
// request/response, so relay reconnects and node certificate rotation never
// interrupt a job. The bounded 30-second guest exec (package guestexec) is
// unchanged and remains the only path for guests that do not advertise
// Capability.
package guestexecjob

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Kind domain-separates a job command from a guestexec.Command, so the two
// canonical encodings (and therefore their signed hashes) can never collide.
const Kind = "guest_exec_job"

// Version is the job command and observation contract version.
const Version = 1

// GuestProtocolVersion is the guest frame version that carries job operations.
// Version-1 frames keep their exact existing meaning and encoding.
const GuestProtocolVersion = 2

// Capabilities a guest must advertise in its version-1 ready response before
// any version-2 job frame is sent. A guest lacking either is refused with
// ErrorUnsupportedByGuest; the host never falls back to the 30-second exec.
const (
	ProtocolCapability = "protocol-v2"
	Capability         = "exec-job-v1"
)

// Runtime bounds. MaxRuntimeCeiling is the protocol's absolute ceiling; the
// control plane's configured maximum (DefaultMaxRuntime unless configured)
// must lie within [MinConfiguredMaxRuntime, MaxRuntimeCeiling].
const (
	MinRuntime              = time.Second
	DefaultMaxRuntime       = time.Hour
	MinConfiguredMaxRuntime = time.Minute
	MaxRuntimeCeiling       = 6 * time.Hour
)

// Output and concurrency bounds.
const (
	// MaxTailBytes bounds each retained stream tail (stdout and stderr each).
	MaxTailBytes = 8192
	// MaxCommandBytes bounds the canonical command encoding.
	MaxCommandBytes = 32 << 10
	// MaxActivePerMachine is the control-plane cap on active jobs per machine.
	MaxActivePerMachine = 2
	// MaxActivePerNode bounds the jobs one node drives at a time.
	MaxActivePerNode = 16
	// MaxRetainedPerProject bounds the job rows of one project (all states)
	// that are still inside their private retention window.
	MaxRetainedPerProject = 1024
	// GuestMaxActive and GuestMaxRecords bound the guest agent's job table.
	GuestMaxActive  = 4
	GuestMaxRecords = 32
	// GuestRetention is how long the guest keeps a finished job's record.
	GuestRetention = time.Hour
	// CancelGrace is the SIGTERM-to-SIGKILL grace of a cancellation.
	CancelGrace = 2 * time.Second
	// CommandLifetime bounds how long an admitted job may wait to be started.
	CommandLifetime = 5 * time.Minute
	// ReportGrace is how long after CommandLifetime a start report may still
	// arrive, and how long a pending job still counts as active.
	ReportGrace = 2 * time.Minute
	// PrivateRetention keeps command and output after the latest possible end.
	PrivateRetention = time.Hour
	// ObservationSlack tolerates scheduling and kill latency over MaxRuntimeMS.
	ObservationSlack = 30 * time.Second
	// StaleObservation is how long a running job may go unobserved before its
	// state is shown as unknown (observation_lost) once its deadline has passed.
	StaleObservation = 5 * time.Minute
)

// States. "pending" exists only in the control plane.
const (
	StatePending     = "pending"
	StateRunning     = "running"
	StateExited      = "exited"
	StateCanceled    = "canceled"
	StateTimedOut    = "timed_out"
	StateStartFailed = "start_failed"
	StateRejected    = "rejected"
	StateLost        = "lost"
	StateUnknown     = "unknown"
)

// Error codes carried by rejected, lost and unknown observations.
const (
	ErrorUnsupportedByGuest  = "unsupported_by_guest"
	ErrorUnauthorized        = "unauthorized"
	ErrorRuntimeUnavailable  = "runtime_unavailable"
	ErrorGuestBusy           = "guest_busy"
	ErrorInvalidCommand      = "invalid_command"
	ErrorGuestAgentRestarted = "guest_agent_restarted"
	ErrorMachineStopped      = "machine_stopped"
	ErrorMachineDeleted      = "machine_deleted"
	ErrorJobNotFound         = "job_not_found"
	ErrorOutcomeUnknown      = "outcome_unknown"
	ErrorObservationLost     = "observation_lost"
	ErrorStartUnconfirmed    = "start_unconfirmed"
)

// Actions a node may request authority for.
const (
	ActionStart   = "start"
	ActionObserve = "observe"
	ActionCancel  = "cancel"
)

var ErrInvalid = errors.New("invalid guest exec job contract")
var idPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
var hashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var nodePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)
var envPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

// ValidID reports whether s is an opaque 32-hex job identifier.
func ValidID(s string) bool { return idPattern.MatchString(s) }

// ValidAction reports whether a is a node control action.
func ValidAction(a string) bool { return a == ActionStart || a == ActionObserve || a == ActionCancel }

// Terminal reports whether state is final.
func Terminal(state string) bool {
	switch state {
	case StateExited, StateCanceled, StateTimedOut, StateStartFailed, StateRejected, StateLost, StateUnknown:
		return true
	}
	return false
}

// Input is the caller-controlled part of a job, validated before admission.
type Input struct {
	Argv         []string `json:"argv"`
	Env          []string `json:"env"`
	Cwd          string   `json:"cwd"`
	MaxRuntimeMS int64    `json:"max_runtime_ms"`
	TailBytes    int      `json:"tail_bytes"`
}

func validText(s string, max int) bool {
	return len(s) <= max && utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}

// ValidateInput checks caller fields against limit, the configured maximum
// runtime (itself within the protocol ceiling).
func (in Input) Validate(limit time.Duration) error {
	if limit < MinConfiguredMaxRuntime || limit > MaxRuntimeCeiling {
		return ErrInvalid
	}
	if len(in.Argv) < 1 || len(in.Argv) > 64 || len(in.Env) > 64 || in.MaxRuntimeMS < MinRuntime.Milliseconds() || in.MaxRuntimeMS > limit.Milliseconds() || in.TailBytes < 1 || in.TailBytes > MaxTailBytes || !validText(in.Cwd, 4096) || !path.IsAbs(in.Cwd) || !path.IsAbs(in.Argv[0]) {
		return ErrInvalid
	}
	for _, arg := range in.Argv {
		if !validText(arg, 4096) {
			return ErrInvalid
		}
	}
	names := map[string]bool{}
	for _, entry := range in.Env {
		name, _, ok := strings.Cut(entry, "=")
		if !ok || !envPattern.MatchString(name) || !validText(entry, 4096) || names[name] {
			return ErrInvalid
		}
		names[name] = true
	}
	return nil
}

// Command is the immutable, hash-bound job a node starts on one machine
// incarnation. Its hash is what every grant for the job signs.
type Command struct {
	Kind                 string    `json:"kind"`
	Version              int       `json:"version"`
	JobID                string    `json:"job_id"`
	ProjectID            string    `json:"project_id"`
	MachineID            string    `json:"machine_id"`
	AssignmentID         string    `json:"assignment_id"`
	StartOperationID     string    `json:"start_operation_id"`
	StartCommandSHA256   string    `json:"start_command_sha256"`
	NodeID               string    `json:"node_id"`
	NodeGenerationSHA256 string    `json:"node_generation_sha256"`
	MachineGeneration    int64     `json:"machine_generation"`
	AssignmentEpoch      int64     `json:"assignment_epoch"`
	Argv                 []string  `json:"argv"`
	Env                  []string  `json:"env"`
	Cwd                  string    `json:"cwd"`
	MaxRuntimeMS         int64     `json:"max_runtime_ms"`
	TailBytes            int       `json:"tail_bytes"`
	IssuedAt             time.Time `json:"issued_at"`
	ExpiresAt            time.Time `json:"expires_at"`
}

// Input returns the caller-controlled fields.
func (c Command) Input() Input {
	return Input{Argv: c.Argv, Env: c.Env, Cwd: c.Cwd, MaxRuntimeMS: c.MaxRuntimeMS, TailBytes: c.TailBytes}
}

func (c Command) Validate() error {
	if c.Kind != Kind || c.Version != Version || !idPattern.MatchString(c.JobID) || !idPattern.MatchString(c.ProjectID) || !idPattern.MatchString(c.MachineID) || !idPattern.MatchString(c.AssignmentID) || !idPattern.MatchString(c.StartOperationID) || !hashPattern.MatchString(c.StartCommandSHA256) || !nodePattern.MatchString(c.NodeID) || !hashPattern.MatchString(c.NodeGenerationSHA256) || c.MachineGeneration < 1 || c.AssignmentEpoch < 1 || c.IssuedAt.IsZero() || !c.ExpiresAt.After(c.IssuedAt) || c.ExpiresAt.Sub(c.IssuedAt) > CommandLifetime {
		return ErrInvalid
	}
	// The command is checked against the protocol ceiling; the narrower
	// configured maximum is enforced once, at admission.
	if c.Input().Validate(MaxRuntimeCeiling) != nil {
		return ErrInvalid
	}
	raw, e := json.Marshal(c)
	if e != nil || len(raw) > MaxCommandBytes {
		return ErrInvalid
	}
	return nil
}

// Canonical sorts the environment and normalizes timestamps to UTC.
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

// ValidateAt applies start freshness: a job can be started only before
// ExpiresAt. Observation and cancellation are not bounded by it.
func (c Command) ValidateAt(now time.Time) error {
	if e := c.Validate(); e != nil {
		return e
	}
	if now.IsZero() || !now.Before(c.ExpiresAt) || c.IssuedAt.After(now.Add(5*time.Second)) {
		return ErrInvalid
	}
	return nil
}

// Deadline is the latest instant a correctly enforced job can still run.
func (c Command) Deadline() time.Time {
	return c.ExpiresAt.Add(time.Duration(c.MaxRuntimeMS)*time.Millisecond + CancelGrace + ObservationSlack)
}

// PrivateUntil is when command and output are purged, fixed at admission.
func (c Command) PrivateUntil() time.Time { return c.Deadline().Add(PrivateRetention) }

// Observation is one bounded snapshot of a job, produced by the helper from a
// guest status and relayed unchanged through the node to the control plane.
type Observation struct {
	Version       int    `json:"version"`
	JobID         string `json:"job_id"`
	CommandSHA256 string `json:"command_sha256"`
	State         string `json:"state"`
	ErrorCode     string `json:"error_code,omitempty"`
	ExitCode      *int   `json:"exit_code,omitempty"`
	Stdout        []byte `json:"stdout,omitempty"`
	Stderr        []byte `json:"stderr,omitempty"`
	StdoutBytes   int64  `json:"stdout_bytes"`
	StderrBytes   int64  `json:"stderr_bytes"`
	// Truncated reports that at least one stream produced more bytes than its
	// retained tail; the tails keep the most recent bytes.
	Truncated       bool      `json:"truncated"`
	CancelRequested bool      `json:"cancel_requested,omitempty"`
	AgentEpoch      string    `json:"agent_epoch,omitempty"`
	ElapsedMS       int64     `json:"elapsed_ms"`
	ObservedAt      time.Time `json:"observed_at"`
}

var epochPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// ValidateFor binds an observation to its command and checks state invariants.
func (o Observation) ValidateFor(c Command) error {
	hash, e := c.SHA256()
	if e != nil {
		return e
	}
	if o.Version != Version || o.JobID != c.JobID || o.CommandSHA256 != hash || o.ObservedAt.IsZero() || len(o.Stdout) > c.TailBytes || len(o.Stderr) > c.TailBytes || o.StdoutBytes < int64(len(o.Stdout)) || o.StderrBytes < int64(len(o.Stderr)) || o.ElapsedMS < 0 {
		return ErrInvalid
	}
	if o.Truncated != (o.StdoutBytes > int64(len(o.Stdout)) || o.StderrBytes > int64(len(o.Stderr))) {
		return ErrInvalid
	}
	if o.AgentEpoch != "" && !epochPattern.MatchString(o.AgentEpoch) {
		return ErrInvalid
	}
	// ElapsedMS has no upper bound here: a guest that failed to enforce its
	// runtime must still be observable so the node can cancel it.
	switch o.State {
	case StateRunning, StateExited, StateCanceled, StateTimedOut, StateStartFailed:
		if o.ErrorCode != "" || o.AgentEpoch == "" {
			return ErrInvalid
		}
		switch o.State {
		case StateRunning, StateStartFailed:
			if o.ExitCode != nil {
				return ErrInvalid
			}
		case StateExited:
			if o.ExitCode == nil || *o.ExitCode < 0 || *o.ExitCode > 255 {
				return ErrInvalid
			}
		default:
			if o.ExitCode != nil && (*o.ExitCode < -1 || *o.ExitCode > 255) {
				return ErrInvalid
			}
		}
		if o.State == StateStartFailed && (o.StdoutBytes != 0 || o.StderrBytes != 0) {
			return ErrInvalid
		}
	case StateRejected, StateLost, StateUnknown:
		if o.ExitCode != nil || len(o.Stdout) != 0 || len(o.Stderr) != 0 || o.StdoutBytes != 0 || o.StderrBytes != 0 || o.ElapsedMS != 0 {
			return ErrInvalid
		}
		allowed := map[string][]string{
			StateRejected: {ErrorUnsupportedByGuest, ErrorUnauthorized, ErrorRuntimeUnavailable, ErrorGuestBusy, ErrorInvalidCommand},
			StateLost:     {ErrorGuestAgentRestarted, ErrorMachineStopped, ErrorMachineDeleted},
			StateUnknown:  {ErrorJobNotFound, ErrorOutcomeUnknown, ErrorObservationLost, ErrorStartUnconfirmed},
		}[o.State]
		ok := false
		for _, code := range allowed {
			ok = ok || code == o.ErrorCode
		}
		if !ok {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	return nil
}

// Refusal builds a terminal observation that carries no process outcome.
func Refusal(c Command, state, code string, now time.Time) (Observation, error) {
	hash, e := c.SHA256()
	if e != nil {
		return Observation{}, e
	}
	o := Observation{Version: Version, JobID: c.JobID, CommandSHA256: hash, State: state, ErrorCode: code, ObservedAt: now.UTC()}
	if e = o.ValidateFor(c); e != nil {
		return Observation{}, e
	}
	return o, nil
}

// ObservationSHA256 hashes the canonical (UTC) encoding of an observation.
func ObservationSHA256(o Observation) string {
	o.ObservedAt = o.ObservedAt.UTC()
	raw, _ := json.Marshal(o)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
