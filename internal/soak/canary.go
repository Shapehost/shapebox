package soak

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"
)

// State-loss canaries. With state_canary configured, every machine the
// harness creates gets a disk marker (random content written durably to each
// configured path; the harness keeps its SHA-256) and a RAM canary (a token in
// a tmpfs directory plus a detached process whose argv carries the token).
// The harness verifies them through the ordinary guest exec API:
//
//   - after stop_start: every disk marker; the RAM canary is then planted again
//     (a cold restart loses RAM by design);
//   - after checkpoint_cycle (suspend/resume): every disk marker and the RAM
//     canary, process included;
//   - after snapshot_restore: the source's disk markers in the restored
//     machine, which then gets its own RAM canary.
//
// A mismatch is a typed StateLossError recorded as a failed canary_verify
// event; the report's state_loss check fails on any of them.

// Canary events: plant writes markers, verify checks them.
const (
	ActionCanaryPlant  = "canary_plant"
	ActionCanaryVerify = "canary_verify"
)

// StateLossKind is the typed category of one marker mismatch.
type StateLossKind string

const (
	// StateDiskMissing: a disk marker file is gone.
	StateDiskMissing StateLossKind = "disk_missing"
	// StateDiskChanged: a disk marker's SHA-256 differs from the one written.
	StateDiskChanged StateLossKind = "disk_changed"
	// StateRAMMissing: the tmpfs canary file is gone (RAM not restored).
	StateRAMMissing StateLossKind = "ram_missing"
	// StateRAMChanged: the tmpfs canary holds another token.
	StateRAMChanged StateLossKind = "ram_changed"
	// StateRAMProcessLost: the canary file survived but its process did not.
	StateRAMProcessLost StateLossKind = "ram_process_lost"
)

// StateLossKinds lists every kind in report order.
var StateLossKinds = []StateLossKind{StateDiskMissing, StateDiskChanged, StateRAMMissing, StateRAMChanged, StateRAMProcessLost}

// StateLossError is a marker mismatch found by a canary verification.
type StateLossError struct{ Kind StateLossKind }

func (e *StateLossError) Error() string { return "state loss: " + string(e.Kind) }

// errCanaryKept: the machine is kept for recovery; no canary command ran.
var errCanaryKept = errors.New("machine kept for recovery")

// errCanaryUnsupported: the RAM canary directory is not on tmpfs.
var errCanaryUnsupported = errors.New("RAM canary directory is not tmpfs")

// Guest exit codes of canaryScript. Anything else non-zero is exec_nonzero.
const (
	exitDiskMissing    = 80
	exitDiskChanged    = 81
	exitRAMMissing     = 82
	exitRAMChanged     = 83
	exitRAMProcessLost = 84
	exitNotTmpfs       = 85
)

// canaryExitError maps a guest exit code to a typed error.
func canaryExitError(code int) error {
	switch code {
	case 0:
		return nil
	case exitDiskMissing:
		return &StateLossError{StateDiskMissing}
	case exitDiskChanged:
		return &StateLossError{StateDiskChanged}
	case exitRAMMissing:
		return &StateLossError{StateRAMMissing}
	case exitRAMChanged:
		return &StateLossError{StateRAMChanged}
	case exitRAMProcessLost:
		return &StateLossError{StateRAMProcessLost}
	case exitNotTmpfs:
		return errCanaryUnsupported
	}
	return errExecFailed
}

// canaryScript runs operation triples "OP A B" given as positional
// arguments, in order, and stops at the first failure. POSIX sh plus
// coreutils (sha256sum, stat -f), util-linux setsid, tr and grep.
//
//	disk-plant  PATH CONTENT  write CONTENT to PATH durably (temp file, sync, rename, sync)
//	disk-verify PATH SHA256   exit 80 if PATH is missing, 81 if its SHA-256 differs
//	ram-plant   DIR  TOKEN    on tmpfs DIR (else exit 85): start a detached process whose
//	                          argv holds agents-cloud-soak-TOKEN, record its pid, write TOKEN
//	ram-verify  DIR  TOKEN    exit 82 if DIR/canary is missing, 83 if it differs, 84 if
//	                          the recorded process is gone or is not the canary
const canaryScript = `set -u
while [ $# -ge 3 ]; do
  op=$1 a=$2 b=$3
  shift 3
  case $op in
  disk-plant)
    mkdir -p "$(dirname "$a")" || exit 1
    printf '%s' "$b" > "$a.tmp" && sync && mv -f "$a.tmp" "$a" && sync || exit 1 ;;
  disk-verify)
    [ -f "$a" ] || exit 80
    h=$(sha256sum < "$a") || exit 1
    [ "${h%% *}" = "$b" ] || exit 81 ;;
  ram-plant)
    mkdir -p "$a" || exit 1
    [ "$(stat -f -c %T "$a")" = tmpfs ] || exit 85
    rm -f "$a/pid.new"
    setsid sh -c 'printf "%s\n" "$$" > "$1.tmp" && mv -f "$1.tmp" "$1"; while :; do sleep 86400; done' "agents-cloud-soak-$b" "$a/pid.new" </dev/null >/dev/null 2>&1 &
    i=0
    while [ ! -s "$a/pid.new" ]; do i=$((i+1)); [ $i -le 200 ] || exit 1; sleep 0.05; done
    mv -f "$a/pid.new" "$a/pid" && printf '%s' "$b" > "$a/canary" || exit 1 ;;
  ram-verify)
    [ -f "$a/canary" ] || exit 82
    [ "$(cat "$a/canary")" = "$b" ] || exit 83
    p=$(cat "$a/pid" 2>/dev/null) || exit 84
    case $p in ''|*[!0-9]*) exit 84 ;; esac
    [ -r "/proc/$p/cmdline" ] && tr '\0' '\n' < "/proc/$p/cmdline" | grep -qx "agents-cloud-soak-$b" || exit 84 ;;
  *) exit 2 ;;
  esac
done
[ $# -eq 0 ] || exit 2
`

// canaryArgv builds the guest command for a list of operation triples.
func canaryArgv(ops ...string) []string {
	return append([]string{"/bin/sh", "-c", canaryScript, "agents-cloud-soak"}, ops...)
}

// diskMarker is one written marker: the path and the SHA-256 of its content.
type diskMarker struct{ path, sha string }

// machineCanary is the harness's record of a machine's canaries. A disk
// marker list is nil until planted; ram is "" while no RAM canary is live.
type machineCanary struct {
	disk []diskMarker
	ram  string
}

func randomToken() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (r *Runner) canaryOn() bool { return r.Cfg.StateCanary != nil }

func (r *Runner) ramCanaryOn() bool { return r.canaryOn() && !r.Cfg.StateCanary.DisableRAM }

// canaryExec runs one canary command and records it as action with the
// lifecycle step it follows. A machine kept under preserve_on_failure gets
// no further guest command, so nothing runs (or is recorded) for it.
func (r *Runner) canaryExec(ctx context.Context, w int, action, step string, m *fleetMachine, ops []string) error {
	if r.fleet.isKept(m) {
		return errCanaryKept
	}
	start := time.Now()
	code, err := r.API.Exec(ctx, m.id, canaryArgv(ops...), r.Cfg.ExecTimeout.Duration)
	if err == nil {
		err = canaryExitError(code)
	}
	r.recordStep(w, action, step, m, "", start, err)
	return err
}

// plantDisk writes fresh disk markers into m and remembers their hashes.
func (r *Runner) plantDisk(ctx context.Context, w int, step string, m *fleetMachine) {
	var ops []string
	var markers []diskMarker
	for _, p := range r.Cfg.StateCanary.DiskPaths {
		content := randomToken()
		sum := sha256.Sum256([]byte(content))
		ops = append(ops, "disk-plant", p, content)
		markers = append(markers, diskMarker{path: p, sha: hex.EncodeToString(sum[:])})
	}
	if r.canaryExec(ctx, w, ActionCanaryPlant, step, m, ops) == nil {
		r.setCanary(m, func(c *machineCanary) { c.disk = markers })
	}
}

// plantRAM starts a fresh RAM canary in m, whose RAM record is empty (a new,
// restored or just restarted machine).
func (r *Runner) plantRAM(ctx context.Context, w int, step string, m *fleetMachine) {
	if !r.ramCanaryOn() {
		return
	}
	token := randomToken()
	if r.canaryExec(ctx, w, ActionCanaryPlant, step, m, []string{"ram-plant", r.Cfg.StateCanary.RAMDirectory, token}) == nil {
		r.setCanary(m, func(c *machineCanary) { c.ram = token })
	}
}

// verify checks m's disk markers and its live RAM canary, if any (a stop
// drops the RAM record, and a restored machine starts without one). It
// records nothing when m has no planted canary to check.
func (r *Runner) verify(ctx context.Context, w int, step string, m *fleetMachine) error {
	c := r.canaryOf(m)
	var ops []string
	for _, d := range c.disk {
		ops = append(ops, "disk-verify", d.path, d.sha)
	}
	if c.ram != "" {
		ops = append(ops, "ram-verify", r.Cfg.StateCanary.RAMDirectory, c.ram)
	}
	if len(ops) == 0 {
		return nil
	}
	return r.canaryExec(ctx, w, ActionCanaryVerify, step, m, ops)
}

func (r *Runner) canaryOf(m *fleetMachine) machineCanary {
	r.fleet.mu.Lock()
	defer r.fleet.mu.Unlock()
	return machineCanary{disk: append([]diskMarker(nil), m.canary.disk...), ram: m.canary.ram}
}

func (r *Runner) setCanary(m *fleetMachine, fn func(*machineCanary)) {
	r.fleet.mu.Lock()
	fn(&m.canary)
	r.fleet.mu.Unlock()
}

// afterCreate plants both canaries in a machine that reached running.
func (r *Runner) afterCreate(ctx context.Context, w int, m *fleetMachine) {
	if !r.canaryOn() {
		return
	}
	r.plantDisk(ctx, w, "create", m)
	r.plantRAM(ctx, w, "create", m)
}

// afterStopStart verifies the disk markers after a cold restart and plants a
// new RAM canary, since the restart lost the old one by design.
func (r *Runner) afterStopStart(ctx context.Context, w int, m *fleetMachine) {
	if !r.canaryOn() {
		return
	}
	// The stop already dropped the RAM canary record (actAs).
	if r.verify(ctx, w, "stop_start", m) != nil {
		return
	}
	r.plantRAM(ctx, w, "stop_start", m)
}

// afterCheckpointCycle verifies disk markers and the RAM canary after resume.
func (r *Runner) afterCheckpointCycle(ctx context.Context, w int, m *fleetMachine) {
	if r.canaryOn() {
		r.verify(ctx, w, "checkpoint_cycle", m)
	}
}

// afterRestore verifies the source's disk markers in the restored machine,
// which inherits them, then gives it its own RAM canary.
func (r *Runner) afterRestore(ctx context.Context, w int, source, restored *fleetMachine) {
	if !r.canaryOn() {
		return
	}
	disk := r.canaryOf(source).disk
	r.setCanary(restored, func(c *machineCanary) { c.disk = disk })
	if r.verify(ctx, w, "snapshot_restore", restored) != nil {
		return
	}
	r.plantRAM(ctx, w, "snapshot_restore", restored)
}

// StateLossRecord is one typed mismatch in the report.
type StateLossRecord struct {
	Time    time.Time     `json:"t"`
	Machine string        `json:"machine,omitempty"`
	Step    string        `json:"step,omitempty"`
	Kind    StateLossKind `json:"kind"`
}

// StateLossSummary is the typed result of the canary verifications.
type StateLossSummary struct {
	// Verified counts verifications that found every marker intact.
	Verified int `json:"verified"`
	// Unverified counts verifications that could not run to a verdict
	// (transport, timeout, non-canary exit); they count as action failures.
	Unverified int `json:"unverified"`
	// Planted and PlantFailures count canary_plant events.
	Planted       int `json:"planted"`
	PlantFailures int `json:"plant_failures"`
	// Losses lists every mismatch; ByKind and ByStep count them.
	Losses []StateLossRecord     `json:"losses"`
	ByKind map[StateLossKind]int `json:"by_kind"`
	ByStep map[string]int        `json:"by_step"`
}

// stateLossOf summarises canary events. A failure whose category is a
// state-loss kind is a loss; any other failure is unverified.
func stateLossOf(events []Event) StateLossSummary {
	s := StateLossSummary{Losses: []StateLossRecord{}, ByKind: map[StateLossKind]int{}, ByStep: map[string]int{}}
	kinds := map[string]StateLossKind{}
	for _, k := range StateLossKinds {
		kinds["state_"+string(k)] = k
	}
	for _, e := range events {
		switch e.Action {
		case ActionCanaryPlant:
			if e.Outcome == "success" {
				s.Planted++
			} else {
				s.PlantFailures++
			}
		case ActionCanaryVerify:
			if e.Outcome == "success" {
				s.Verified++
				continue
			}
			k, ok := kinds[e.Error]
			if !ok {
				s.Unverified++
				continue
			}
			s.Losses = append(s.Losses, StateLossRecord{Time: e.Time, Machine: e.Machine, Step: e.Step, Kind: k})
			s.ByKind[k]++
			s.ByStep[e.Step]++
		}
	}
	return s
}
