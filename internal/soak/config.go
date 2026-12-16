// Package soak drives a configurable mixed workload against a control-plane
// API, records metrics snapshots over time, detects resource leaks after a
// drain, and renders capacity/latency reports from the recorded files.
//
// The harness uses only the browser-facing user API (internal/userclient) and
// unauthenticated loopback/protected-network Prometheus endpoints. It never
// connects to PostgreSQL, the privileged helper or a node directly, so it can
// run from an operator workstation or a lab host against any installation.
package soak

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

// Duration is a JSON string duration such as "90s" or "72h".
type Duration struct{ time.Duration }

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return errors.New("durations must be strings such as \"30s\"")
	}
	v, err := time.ParseDuration(s)
	if err != nil || v < 0 {
		return fmt.Errorf("invalid duration %q", s)
	}
	d.Duration = v
	return nil
}

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(d.String()) }

// SnapshotBudget limits captures by this runner. Only omission leaves it
// unlimited. Reject explicit zero, null and conflicting duplicate inputs.
type SnapshotBudget int

func (b *SnapshotBudget) UnmarshalJSON(raw []byte) error {
	var n int
	if *b != 0 || json.Unmarshal(raw, &n) != nil || n < 1 || n > 512 {
		return errors.New("snapshot_budget must be a single integer in 1..512")
	}
	*b = SnapshotBudget(n)
	return nil
}

// Target is one Prometheus endpoint to sample.
type Target struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

// Mix holds relative weights of workload actions. An action whose
// precondition no machine meets is skipped for that pick.
type Mix struct {
	Create          int `json:"create"`
	StopStart       int `json:"stop_start"`
	Delete          int `json:"delete"`
	Snapshot        int `json:"snapshot"`
	CheckpointCycle int `json:"checkpoint_cycle"`
	StoragePressure int `json:"storage_pressure"`
	// Stream drives one browser stream session (see Config.Stream).
	Stream int `json:"stream,omitempty"`
	// SnapshotRestore stops a machine if needed, snapshots it, restores the
	// snapshot into a new machine and deletes the snapshot. Omitted (0) by
	// default, so earlier configurations run unchanged.
	SnapshotRestore    int `json:"snapshot_restore,omitempty"`
	PublicationRestore int `json:"publication_restore,omitempty"`
}

// StateCanary configures the state-loss canaries (see canary.go). Present,
// even as {}, turns them on; absent leaves them off as in earlier runs.
type StateCanary struct {
	// DiskPaths are guest files that receive a random marker at create.
	// Default: one on the writable root and one on /data.
	DiskPaths []string `json:"disk_paths,omitempty"`
	// RAMDirectory must be on tmpfs in the guest. Default /run/agents-cloud-soak.
	RAMDirectory string `json:"ram_directory,omitempty"`
	// DisableRAM turns the RAM canary off (disk markers only).
	DisableRAM bool `json:"disable_ram,omitempty"`
}

// DefaultCanaryDiskPaths are the default disk marker paths.
var DefaultCanaryDiskPaths = []string{"/var/lib/agents-cloud-soak/marker", "/data/agents-cloud-soak/marker"}

// DefaultCanaryRAMDirectory is the default tmpfs canary directory.
const DefaultCanaryRAMDirectory = "/run/agents-cloud-soak"

// guestPath is a conservative absolute guest path for canary files.
var guestPath = regexp.MustCompile(`^(/[A-Za-z0-9_.-]+){2,16}$`)

func validGuestPath(p string) bool {
	return len(p) <= 255 && guestPath.MatchString(p) && filepath.Clean(p) == p
}

func (s *StateCanary) validate() error {
	if len(s.DiskPaths) == 0 {
		s.DiskPaths = append([]string(nil), DefaultCanaryDiskPaths...)
	}
	if s.RAMDirectory == "" {
		s.RAMDirectory = DefaultCanaryRAMDirectory
	}
	if len(s.DiskPaths) > 8 {
		return errors.New("state_canary.disk_paths holds at most 8 paths")
	}
	seen := map[string]bool{}
	for _, p := range s.DiskPaths {
		if !validGuestPath(p) || seen[p] {
			return errors.New("state_canary.disk_paths need unique absolute guest file paths below a directory")
		}
		seen[p] = true
	}
	if !validGuestPath(s.RAMDirectory) || seen[s.RAMDirectory] {
		return errors.New("state_canary.ram_directory needs an absolute guest directory below /")
	}
	return nil
}

// Tolerances bound acceptable growth between the drained baseline and the
// drained final sample. Zero values select the defaults in Validate.
type Tolerances struct {
	OpenFDs          float64 `json:"open_fds"`
	Goroutines       float64 `json:"goroutines"`
	HelperPids       float64 `json:"helper_pids"`
	DiskFreeBytes    float64 `json:"disk_free_bytes"`
	ResidentGrowth   float64 `json:"resident_growth_ratio"`
	ActionFailure    float64 `json:"action_failure_ratio"`
	ScrapeFailure    float64 `json:"scrape_failure_ratio"`
	GCPauseP99Second float64 `json:"gc_pause_p99_seconds"`
}

// Config is the strict JSON soak configuration.
type Config struct {
	Origin         string `json:"origin"`
	CAFile         string `json:"ca_file,omitempty"`
	DevLoopback    bool   `json:"dev_loopback,omitempty"`
	StateDirectory string `json:"state_directory"`
	Email          string `json:"email"`
	PasswordFile   string `json:"password_file"`
	Project        string `json:"project"`
	Template       string `json:"template"`

	OutputDirectory string           `json:"output_directory"`
	Duration        Duration         `json:"duration"`
	Workers         int              `json:"workers"`
	MaxMachines     int              `json:"max_machines"`
	ThinkTime       Duration         `json:"think_time"`
	ActionTimeout   Duration         `json:"action_timeout"`
	PollInterval    Duration         `json:"poll_interval"`
	Mix             Mix              `json:"mix"`
	PublicationSeed *PublicationSeed `json:"publication_seed,omitempty"`
	SnapshotBudget  SnapshotBudget   `json:"snapshot_budget,omitempty"`

	// SessionWorkers run short guest exec sessions concurrently with the
	// lifecycle workload against running machines.
	SessionWorkers int      `json:"session_workers"`
	SessionArgv    []string `json:"session_argv,omitempty"`
	// Stream configures the optional stream action (mix.stream). Omitted
	// with mix.stream > 0, it takes the defaults in StreamConfig.
	Stream *StreamConfig `json:"stream,omitempty"`
	// StoragePressureArgv writes guest data; the default overwrites one fixed
	// file so repeated pressure is bounded per machine.
	StoragePressureArgv []string `json:"storage_pressure_argv,omitempty"`
	ExecTimeout         Duration `json:"exec_timeout"`

	Targets        []Target   `json:"targets"`
	SampleInterval Duration   `json:"sample_interval"`
	Settle         Duration   `json:"settle"`
	DrainTimeout   Duration   `json:"drain_timeout"`
	Tolerances     Tolerances `json:"tolerances"`
	// PreserveOnFailure keeps the machine of the run's first failed action
	// untouched for typed recovery: the steady phase ends, that machine and
	// its snapshots get no further action and no drain (no resume, stop or
	// delete), every other harness machine and snapshot is still drained, and
	// preserved.json records the failure. Off by default; a signal does not
	// override it.
	PreserveOnFailure bool `json:"preserve_on_failure,omitempty"`
	// StateCanary turns on state-loss canaries; nil (absent) leaves them off.
	StateCanary *StateCanary `json:"state_canary,omitempty"`
	// KeepBucketsFor lists histogram families whose buckets are recorded in
	// samples; other families keep only _sum/_count to bound sample size.
	KeepBucketsFor []string `json:"keep_buckets_for,omitempty"`
}

// MaxExecTimeout is the guest exec command bound (guestexec TimeoutMS <= 30000).
const MaxExecTimeout = 30 * time.Second

var identifier = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
var targetName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

// DefaultKeepBuckets are latency families whose buckets support percentiles.
var DefaultKeepBuckets = []string{
	"shapebox_operation_step_duration_seconds",
	"shapebox_http_request_duration_seconds",
	"shapebox_node_helper_call_duration_seconds",
	"shapebox_node_vm_readiness_seconds",
	"shapebox_node_heartbeat_duration_seconds",
}

// LoadConfig reads a strict JSON configuration and applies defaults.
func LoadConfig(path string) (Config, error) {
	var c Config
	b, err := os.ReadFile(path)
	if err != nil {
		return c, errors.New("cannot read soak configuration")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err = d.Decode(&c); err != nil {
		return c, fmt.Errorf("invalid soak configuration: %w", err)
	}
	if d.Decode(&struct{}{}) != io.EOF {
		return c, errors.New("trailing soak configuration")
	}
	return c, c.Validate()
}

func defaultDuration(d *Duration, v time.Duration) {
	if d.Duration == 0 {
		d.Duration = v
	}
}

func defaultFloat(f *float64, v float64) {
	if *f == 0 {
		*f = v
	}
}

// Validate checks the configuration and fills defaults in place.
func (c *Config) Validate() error {
	u, err := url.Parse(c.Origin)
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(c.DevLoopback && u.Scheme == "http")) {
		return errors.New("origin must be an HTTPS origin (HTTP only with dev_loopback)")
	}
	if !identifier.MatchString(c.Project) || !identifier.MatchString(c.Template) {
		return errors.New("project and template identifiers required")
	}
	if c.Email == "" || c.PasswordFile == "" || !filepath.IsAbs(c.PasswordFile) {
		return errors.New("email and absolute password_file required")
	}
	if !filepath.IsAbs(c.StateDirectory) || !filepath.IsAbs(c.OutputDirectory) {
		return errors.New("absolute state_directory and output_directory required")
	}
	if c.Duration.Duration <= 0 {
		return errors.New("positive duration required")
	}
	if c.Workers < 1 || c.Workers > 64 || c.MaxMachines < 1 || c.MaxMachines > 1024 || c.SessionWorkers < 0 || c.SessionWorkers > 256 {
		return errors.New("workers 1..64, max_machines 1..1024 and session_workers 0..256 required")
	}
	if c.SnapshotBudget < 0 || c.SnapshotBudget > 512 {
		return errors.New("snapshot_budget must be in 1..512 when set")
	}
	m := c.Mix
	for _, w := range []int{m.Create, m.StopStart, m.Delete, m.Snapshot, m.CheckpointCycle, m.StoragePressure, m.SnapshotRestore, m.PublicationRestore, m.Stream} {
		if w < 0 {
			return errors.New("mix weights must be non-negative")
		}
	}
	if (m.PublicationRestore > 0) != (c.PublicationSeed != nil) || c.PublicationSeed != nil && !c.PublicationSeed.valid() {
		return errors.New("mix.publication_restore requires a matching publication_seed with ID, source manifest and marker digests")
	}
	if m.Create <= 0 {
		return errors.New("mix.create must be positive")
	}
	if c.StateCanary != nil {
		if err := c.StateCanary.validate(); err != nil {
			return err
		}
	}
	if len(c.Targets) == 0 {
		return errors.New("at least one metrics target required")
	}
	seen := map[string]bool{}
	for _, t := range c.Targets {
		tu, err := url.Parse(t.URL)
		if !targetName.MatchString(t.Name) || seen[t.Name] || err != nil || (tu.Scheme != "http" && tu.Scheme != "https") || tu.Host == "" || tu.User != nil {
			return errors.New("targets need unique names and http(s) URLs without credentials")
		}
		seen[t.Name] = true
	}
	defaultDuration(&c.ThinkTime, 5*time.Second)
	defaultDuration(&c.ActionTimeout, 15*time.Minute)
	defaultDuration(&c.PollInterval, 5*time.Second)
	defaultDuration(&c.ExecTimeout, MaxExecTimeout)
	defaultDuration(&c.SampleInterval, time.Minute)
	defaultDuration(&c.Settle, 2*time.Minute)
	defaultDuration(&c.DrainTimeout, 30*time.Minute)
	// Guest exec refuses commands above its 30 s bound before transmitting
	// anything, so a larger timeout would fail every session action locally.
	if c.ExecTimeout.Duration < time.Millisecond || c.ExecTimeout.Duration > MaxExecTimeout {
		return errors.New("exec_timeout must be between 1ms and 30s")
	}
	if c.PollInterval.Duration < time.Second || c.SampleInterval.Duration < time.Second {
		return errors.New("poll_interval and sample_interval must be at least 1s")
	}
	if m.Stream > 0 && c.Stream == nil {
		c.Stream = &StreamConfig{}
	}
	if c.Stream != nil {
		if err := c.Stream.validate(c.Project, c.ActionTimeout.Duration); err != nil {
			return err
		}
	}
	if len(c.SessionArgv) == 0 {
		c.SessionArgv = []string{"/bin/sh", "-c", "true"}
	}
	if len(c.StoragePressureArgv) == 0 {
		c.StoragePressureArgv = defaultPressureCommand()
	}
	if len(c.KeepBucketsFor) == 0 {
		c.KeepBucketsFor = DefaultKeepBuckets
	}
	t := &c.Tolerances
	defaultFloat(&t.OpenFDs, 16)
	defaultFloat(&t.Goroutines, 64)
	defaultFloat(&t.HelperPids, 0.5)
	defaultFloat(&t.DiskFreeBytes, 1<<30)
	defaultFloat(&t.ResidentGrowth, 0.25)
	defaultFloat(&t.ActionFailure, 0.01)
	defaultFloat(&t.ScrapeFailure, 0.02)
	defaultFloat(&t.GCPauseP99Second, 0.05)
	return nil
}

// A successful exit confirms the logical length of the guest file. Rewrites
// of the same file cannot be added up to infer disk allocation.
func defaultPressureCommand() []string {
	return []string{"/bin/sh", "-c", `dd if=/dev/zero of="$1" bs=1M count=256 conv=fsync 2>/dev/null &&
test -f "$1" && size=$(wc -c < "$1") && test "$size" -eq 268435456`, "soak-pressure", "/var/tmp/agents-cloud-soak.fill"}
}
