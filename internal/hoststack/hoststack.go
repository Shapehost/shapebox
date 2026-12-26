// Package hoststack is the CKP-22 host-stack guard. A RAM checkpoint is bound
// to the host stack that captured it (checkpoint.Compatibility: architecture,
// host identity, kernel, CPU model/flags/microcode and Firecracker/jailer).
// Kernel, microcode and Firecracker packages can change outside the installer,
// so the node compares the stack it observes on every heartbeat with the
// baseline recorded by the last installer-sanctioned change and, on a
// mismatch, stops admitting RAM-checkpoint resumes and reports the condition.
//
// The guard never deletes, moves or alters a checkpoint. It only refuses new
// resumes and reports; every way out is an existing explicit operation.
package hoststack

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

// BaselineFileName is the baseline's name inside the node agent's state
// directory. Only the root sanction command writes it; the node agent only
// reads it.
const BaselineFileName = "host-stack-baseline.json"

// BaselineSource names the only writer of a baseline.
const BaselineSource = "vmctl-node-host-stack-sanction"

// Guard states reported by the node agent (heartbeat capability host_stack).
const (
	// StateUnbaselined: no baseline was ever sanctioned. The guard is not
	// armed and nothing is refused (REV_S3 nodes and fresh installs).
	StateUnbaselined = "unbaselined"
	// StateSanctioned: the observed stack equals the baseline.
	StateSanctioned = "sanctioned"
	// StateChanged: the observed stack differs from the baseline.
	StateChanged = "changed"
	// StateUnverified: a baseline exists (or is unreadable or invalid) but
	// the current stack could not be observed and verified.
	StateUnverified = "unverified"
)

// Typed refusal reasons for a RAM-checkpoint resume.
const (
	ReasonChanged    = "host_stack_changed"
	ReasonUnverified = "host_stack_unverified"
)

// Changed-field names. "cpu" covers the CPU model, stepping, flags and the
// per-processor microcode revision.
const (
	FieldArchitecture = "architecture"
	FieldHostID       = "host_id"
	FieldKernel       = "kernel"
	FieldCPU          = "cpu"
	FieldFirecracker  = "firecracker"
	FieldJailer       = "jailer"
)

var allFields = []string{FieldArchitecture, FieldCPU, FieldFirecracker, FieldHostID, FieldJailer, FieldKernel}

var knownField = map[string]bool{FieldArchitecture: true, FieldCPU: true, FieldFirecracker: true, FieldHostID: true, FieldJailer: true, FieldKernel: true}

var digest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Stack is the host stack a RAM checkpoint depends on, without the boot ID:
// a reboot strands RAM checkpoints through the boot binding and has its own
// recovery contract, so it is not a host-stack change.
type Stack struct {
	Version              int    `json:"version"`
	Architecture         string `json:"architecture"`
	HostIDSHA256         string `json:"host_id_sha256"`
	Kernel               string `json:"kernel"`
	CPUFingerprintSHA256 string `json:"cpu_fingerprint_sha256"`
	FirecrackerSHA256    string `json:"firecracker_sha256"`
	JailerSHA256         string `json:"jailer_sha256"`
}

func boundedText(s string, n int) bool {
	if s == "" || len(s) > n || !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func (s Stack) Valid() bool {
	return s.Version == 1 && (s.Architecture == "amd64" || s.Architecture == "arm64") && digest.MatchString(s.HostIDSHA256) && boundedText(s.Kernel, 512) && digest.MatchString(s.CPUFingerprintSHA256) && digest.MatchString(s.FirecrackerSHA256) && digest.MatchString(s.JailerSHA256)
}

// SHA256 is a domain-separated digest of the stack.
func (s Stack) SHA256() string {
	b, _ := json.Marshal(s)
	sum := sha256.Sum256(append([]byte("agents-cloud-host-stack-v1\n"), b...))
	return hex.EncodeToString(sum[:])
}

// ChangedFields names, sorted, every field in which s and o differ.
func (s Stack) ChangedFields(o Stack) []string {
	changed := []string{}
	if s.Architecture != o.Architecture {
		changed = append(changed, FieldArchitecture)
	}
	if s.CPUFingerprintSHA256 != o.CPUFingerprintSHA256 {
		changed = append(changed, FieldCPU)
	}
	if s.FirecrackerSHA256 != o.FirecrackerSHA256 {
		changed = append(changed, FieldFirecracker)
	}
	if s.HostIDSHA256 != o.HostIDSHA256 {
		changed = append(changed, FieldHostID)
	}
	if s.JailerSHA256 != o.JailerSHA256 {
		changed = append(changed, FieldJailer)
	}
	if s.Kernel != o.Kernel {
		changed = append(changed, FieldKernel)
	}
	return changed
}

// Baseline is the stack recorded by the last sanctioned host change.
type Baseline struct {
	Version      int       `json:"version"`
	Source       string    `json:"source"`
	Stack        Stack     `json:"stack"`
	StackSHA256  string    `json:"stack_sha256"`
	SanctionedAt time.Time `json:"sanctioned_at"`
}

func NewBaseline(s Stack, at time.Time) (Baseline, error) {
	b := Baseline{Version: 1, Source: BaselineSource, Stack: s, StackSHA256: s.SHA256(), SanctionedAt: at.UTC().Truncate(time.Second)}
	if !b.Valid() {
		return Baseline{}, errors.New("invalid host stack baseline")
	}
	return b, nil
}

func (b Baseline) Valid() bool {
	_, offset := b.SanctionedAt.Zone()
	return b.Version == 1 && b.Source == BaselineSource && b.Stack.Valid() && b.StackSHA256 == b.Stack.SHA256() && !b.SanctionedAt.IsZero() && offset == 0 && b.SanctionedAt.Year() >= 2000 && b.SanctionedAt.Year() <= 9999
}

const maxBaselineBytes = 4096

// ErrUnsafeBaseline means a baseline path exists but is not a regular,
// non-symlink file owned by the expected account and closed to every other
// account.
var ErrUnsafeBaseline = errors.New("unsafe host stack baseline file")

// BaselineMode is the baseline's mode: read-only for its owner (the node
// agent account), closed to everyone else. The node state directory admits
// only owner-only entries, so the teardown inventory accepts it unchanged.
const BaselineMode os.FileMode = 0400

// ReadBaseline returns nil and no error when no baseline exists. Any other
// failure (unsafe file, wrong owner, oversize, unknown field, invalid content)
// is an error, which arms the guard as unverified rather than disarming it.
func ReadBaseline(path string, owner int) (*Baseline, error) {
	info, e := os.Lstat(path)
	if errors.Is(e, os.ErrNotExist) {
		return nil, nil
	} else if e != nil {
		return nil, e
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, ErrUnsafeBaseline
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || int64(st.Uid) != int64(owner) {
		return nil, ErrUnsafeBaseline
	}
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	// The opened file must be the inspected one.
	if opened, e := f.Stat(); e != nil || !os.SameFile(info, opened) {
		return nil, ErrUnsafeBaseline
	}
	return DecodeBaseline(f)
}

// DecodeBaseline reads an opened, checked baseline file (bounded), decodes
// it strictly and validates it: ReadBaseline's steps after the open. The
// node agent opens the file below its pinned state directory (SEC-90
// slice 4) and decodes it here.
func DecodeBaseline(r io.Reader) (*Baseline, error) {
	raw, e := io.ReadAll(io.LimitReader(r, maxBaselineBytes+1))
	if e != nil {
		return nil, e
	}
	if len(raw) > maxBaselineBytes {
		return nil, errors.New("host stack baseline exceeds bound")
	}
	var b Baseline
	if e = strictDecode(raw, &b); e != nil {
		return nil, fmt.Errorf("host stack baseline: %w", e)
	}
	if !b.Valid() {
		return nil, errors.New("invalid host stack baseline")
	}
	return &b, nil
}

// WriteBaseline replaces path atomically with b, owned by uid:gid with
// BaselineMode. Only the root sanction command calls it; the node agent only
// reads the result.
func WriteBaseline(path string, b Baseline, uid, gid int) error {
	return publishBaseline(path, b, uid, gid, os.Rename)
}

// CreateBaseline publishes a fully synced first baseline only if the
// destination is still absent. A competing entry must never be replaced.
func CreateBaseline(path string, b Baseline, uid, gid int) error {
	return publishBaseline(path, b, uid, gid, publishFirst)
}

func publishBaseline(path string, b Baseline, uid, gid int, publish func(string, string) error) error {
	if !b.Valid() {
		return errors.New("invalid host stack baseline")
	}
	raw, e := json.MarshalIndent(b, "", "  ")
	if e != nil {
		return e
	}
	raw = append(raw, '\n')
	dir := filepath.Dir(path)
	f, e := os.CreateTemp(dir, ".host-stack-baseline-*")
	if e != nil {
		return e
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, e = f.Write(raw); e == nil {
		e = f.Chown(uid, gid)
	}
	if e == nil {
		e = f.Chmod(BaselineMode)
	}
	if e == nil {
		e = f.Sync()
	}
	if c := f.Close(); e == nil {
		e = c
	}
	if e != nil {
		return e
	}
	if e = publish(tmp, path); e != nil {
		return e
	}
	d, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}

// RemoveBaseline disarms the guard: it unlinks path (never following a
// symlink at it) and syncs the directory. It reports whether this call
// removed the entry. Only the root sanction command calls it (--disarm).
func RemoveBaseline(path string) (bool, error) {
	if _, e := os.Lstat(path); errors.Is(e, os.ErrNotExist) {
		return false, nil
	} else if e != nil {
		return false, e
	}
	err := syscall.Unlink(path)
	removed := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	d, e := os.Open(filepath.Dir(path))
	if e != nil {
		return removed, e
	}
	defer d.Close()
	if e = d.Sync(); e != nil {
		return removed, e
	}
	if _, e = os.Lstat(path); !errors.Is(e, os.ErrNotExist) {
		return removed, errors.New("host stack baseline still present after removal")
	}
	return removed, nil
}

// A baseline or heartbeat must have a single interpretation. Reject
// duplicate names at every depth, case aliases and malformed UTF-8.
// The v1 writer and digest encoding stay unchanged.
func strictDecode(raw []byte, out any) error {
	return jsonv2.Unmarshal(raw, out, jsonv2.RejectUnknownMembers(true))
}

// Status is the node's guard report, sent as the optional heartbeat
// capability "host_stack". It carries digests and field names only.
type Status struct {
	Version        int      `json:"version"`
	State          string   `json:"state"`
	BaselineSHA256 string   `json:"baseline_sha256,omitempty"`
	CurrentSHA256  string   `json:"current_sha256,omitempty"`
	ChangedFields  []string `json:"changed_fields,omitempty"`
}

// Evaluate compares the observed stack (nil when it could not be observed)
// with the baseline read from disk. A baseline read error always arms the
// guard: an unreadable baseline never disarms it.
func Evaluate(baseline *Baseline, baselineErr error, current *Stack) Status {
	s := Status{Version: 1}
	if current != nil && current.Valid() {
		s.CurrentSHA256 = current.SHA256()
	} else {
		current = nil
	}
	switch {
	case baselineErr != nil || (baseline != nil && !baseline.Valid()):
		s.State = StateUnverified
	case baseline == nil:
		s.State = StateUnbaselined
	case current == nil:
		s.State = StateUnverified
		s.BaselineSHA256 = baseline.StackSHA256
	case current.SHA256() == baseline.StackSHA256:
		s.State = StateSanctioned
		s.BaselineSHA256 = baseline.StackSHA256
	default:
		s.State = StateChanged
		s.BaselineSHA256 = baseline.StackSHA256
		s.ChangedFields = baseline.Stack.ChangedFields(*current)
	}
	return s
}

func (s Status) Valid() bool {
	if s.Version != 1 || (s.BaselineSHA256 != "" && !digest.MatchString(s.BaselineSHA256)) || (s.CurrentSHA256 != "" && !digest.MatchString(s.CurrentSHA256)) || len(s.ChangedFields) > len(allFields) {
		return false
	}
	if !sort.StringsAreSorted(s.ChangedFields) {
		return false
	}
	for i, f := range s.ChangedFields {
		if !knownField[f] || (i > 0 && s.ChangedFields[i-1] == f) {
			return false
		}
	}
	switch s.State {
	case StateUnbaselined:
		return s.BaselineSHA256 == "" && len(s.ChangedFields) == 0
	case StateSanctioned:
		return s.BaselineSHA256 != "" && s.CurrentSHA256 == s.BaselineSHA256 && len(s.ChangedFields) == 0
	case StateChanged:
		return s.BaselineSHA256 != "" && s.CurrentSHA256 != "" && s.CurrentSHA256 != s.BaselineSHA256 && len(s.ChangedFields) > 0
	case StateUnverified:
		return len(s.ChangedFields) == 0
	}
	return false
}

// RefusalReason is the typed resume refusal for s, or "" when RAM-checkpoint
// resumes stay admissible.
func (s Status) RefusalReason() string {
	switch s.State {
	case StateUnbaselined, StateSanctioned:
		return ""
	case StateChanged:
		return ReasonChanged
	}
	return ReasonUnverified
}

// ParseStatus strictly decodes a reported host_stack capability.
func ParseStatus(raw []byte) (Status, error) {
	var s Status
	if e := strictDecode(raw, &s); e != nil {
		return Status{}, e
	}
	if !s.Valid() {
		return Status{}, errors.New("invalid host stack status")
	}
	return s, nil
}

// Refusal is the typed refusal of a RAM-checkpoint resume while the host
// stack is not the sanctioned one.
type Refusal struct{ Reason string }

func (e *Refusal) Error() string { return "RAM checkpoint resume refused: " + e.Reason }
