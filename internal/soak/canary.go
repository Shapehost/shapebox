package soak

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"time"
)

// State-loss canaries. With state_canary configured, every machine the
// harness creates gets a disk marker (random content written durably to each
// configured path; the harness keeps its SHA-256) and a RAM canary (a token in
// a tmpfs file plus a detached process whose argv carries another token).
// The harness verifies them through the ordinary guest exec API:
//
//   - after stop_start: every disk marker; the RAM canary is then planted again
//     (a cold restart loses RAM by design);
//   - after checkpoint_cycle (suspend/resume): every disk marker and the RAM
//     canary, process included;
//   - after snapshot_restore: in the restored machine, the disk markers the
//     snapshot captured; the restored machine then gets its own RAM canary.
//
// Markers carry a generation. Every marker content is "g<N>-<random>", where
// N comes from a per-machine counter that only grows. After each successful
// verification the harness rotates every marker it verified: it writes new
// content of a new generation (disk: temporary file, sync, rename, sync) and
// keeps the new SHA-256 and generation. A later check must find exactly the
// latest generation, so a resume from an older checkpoint or a disk reverted
// to an older state shows up as an older generation: a typed rolled-back
// failure. A snapshot records the markers current when it was taken, and a
// restore from it is checked against that record, not the source's latest.
//
// A mismatch is a typed StateLossError recorded as a failed canary_verify
// event; the report's state_loss check fails on any of them. Marker content
// and tokens stay in memory and guest argv only; events and reports carry
// none of them.

// Canary events: plant writes markers, verify checks them, rotate replaces
// verified markers with a new generation.
const (
	ActionCanaryPlant  = "canary_plant"
	ActionCanaryVerify = "canary_verify"
	ActionCanaryRotate = "canary_rotate"
)

// StateLossKind is the typed category of one marker mismatch.
type StateLossKind string

const (
	// StateDiskMissing: a disk marker file is gone.
	StateDiskMissing StateLossKind = "disk_missing"
	// StateDiskChanged: a disk marker's SHA-256 differs from the one written.
	StateDiskChanged StateLossKind = "disk_changed"
	// StateDiskRolledBack: a disk marker holds an older generation.
	StateDiskRolledBack StateLossKind = "disk_rolled_back"
	// StateRAMMissing: the tmpfs canary file is gone (RAM not restored).
	StateRAMMissing StateLossKind = "ram_missing"
	// StateRAMChanged: the tmpfs canary holds other content.
	StateRAMChanged StateLossKind = "ram_changed"
	// StateRAMRolledBack: the tmpfs canary holds an older generation.
	StateRAMRolledBack StateLossKind = "ram_rolled_back"
	// StateRAMProcessLost: the canary file survived but its process did not.
	StateRAMProcessLost StateLossKind = "ram_process_lost"
)

// StateLossKinds lists every kind in report order.
var StateLossKinds = []StateLossKind{StateDiskMissing, StateDiskChanged, StateDiskRolledBack, StateRAMMissing, StateRAMChanged, StateRAMRolledBack, StateRAMProcessLost}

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
	exitDiskRolledBack = 86
	exitRAMRolledBack  = 87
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
	case exitDiskRolledBack:
		return &StateLossError{StateDiskRolledBack}
	case exitRAMMissing:
		return &StateLossError{StateRAMMissing}
	case exitRAMChanged:
		return &StateLossError{StateRAMChanged}
	case exitRAMRolledBack:
		return &StateLossError{StateRAMRolledBack}
	case exitRAMProcessLost:
		return &StateLossError{StateRAMProcessLost}
	case exitNotTmpfs:
		return errCanaryUnsupported
	}
	return errExecFailed
}

// canaryScript runs operations given as positional arguments, in order, and
// stops at the first failure. POSIX sh plus coreutils (sha256sum, head,
// stat -f, sync), util-linux setsid, tr and grep. GEN is the generation the
// marker must hold; ALT is "-" or the SHA-256 of the newer content that a
// rotation whose outcome is unknown may have written.
//
//	disk-write  PATH CONTENT              write CONTENT to PATH durably (temp file, sync, rename, sync)
//	disk-verify PATH GEN SHA ALT          exit 80 if PATH is missing; pass if its SHA-256 is SHA or ALT;
//	                                      else 86 if it holds a generation below GEN, 81 otherwise
//	ram-plant   DIR TOKEN CONTENT         on tmpfs DIR (else exit 85): start a detached process whose
//	                                      argv holds agents-cloud-soak-TOKEN, record its pid, write CONTENT
//	ram-write   DIR CONTENT               replace DIR/canary with CONTENT atomically
//	ram-verify  DIR GEN SHA ALT TOKEN     exit 82 if DIR/canary is missing; unless its SHA-256 is SHA or
//	                                      ALT, 87 if it holds a generation below GEN, 83 otherwise; then
//	                                      84 if the recorded process is gone or is not the canary
const canaryScript = `set -u
older() {
  c=$(head -c 40 "$1") || return 1
  case $c in g[0-9]*-*) ;; *) return 1 ;; esac
  n=${c%%-*}
  n=${n#g}
  case $n in *[!0-9]*) return 1 ;; esac
  [ ${#n} -le 18 ] && [ "$n" -lt "$2" ]
}
same() {
  h=$(sha256sum < "$1") || exit 1
  h=${h%% *}
  [ "$h" = "$2" ] || [ "$h" = "$3" ]
}
while [ $# -gt 0 ]; do
  case $1 in
  disk-write)
    [ $# -ge 3 ] || exit 2
    a=$2 b=$3
    shift 3
    mkdir -p "$(dirname "$a")" || exit 1
    printf '%s' "$b" > "$a.tmp" && sync && mv -f "$a.tmp" "$a" && sync || exit 1 ;;
  disk-verify)
    [ $# -ge 5 ] || exit 2
    a=$2 g=$3 s=$4 x=$5
    shift 5
    [ -f "$a" ] || exit 80
    if ! same "$a" "$s" "$x"; then
      older "$a" "$g" && exit 86
      exit 81
    fi ;;
  ram-plant)
    [ $# -ge 4 ] || exit 2
    a=$2 t=$3 b=$4
    shift 4
    mkdir -p "$a" || exit 1
    [ "$(stat -f -c %T "$a")" = tmpfs ] || exit 85
    rm -f "$a/pid.new"
    setsid sh -c 'printf "%s\n" "$$" > "$1.tmp" && mv -f "$1.tmp" "$1"; while :; do sleep 86400; done' "agents-cloud-soak-$t" "$a/pid.new" </dev/null >/dev/null 2>&1 &
    i=0
    while [ ! -s "$a/pid.new" ]; do i=$((i+1)); [ $i -le 200 ] || exit 1; sleep 0.05; done
    mv -f "$a/pid.new" "$a/pid" && printf '%s' "$b" > "$a/canary.tmp" && mv -f "$a/canary.tmp" "$a/canary" || exit 1 ;;
  ram-write)
    [ $# -ge 3 ] || exit 2
    a=$2 b=$3
    shift 3
    printf '%s' "$b" > "$a/canary.tmp" && mv -f "$a/canary.tmp" "$a/canary" || exit 1 ;;
  ram-verify)
    [ $# -ge 6 ] || exit 2
    a=$2 g=$3 s=$4 x=$5 t=$6
    shift 6
    [ -f "$a/canary" ] || exit 82
    if ! same "$a/canary" "$s" "$x"; then
      older "$a/canary" "$g" && exit 87
      exit 83
    fi
    p=$(cat "$a/pid" 2>/dev/null) || exit 84
    case $p in ''|*[!0-9]*) exit 84 ;; esac
    [ -r "/proc/$p/cmdline" ] && tr '\0' '\n' < "/proc/$p/cmdline" | grep -qx "agents-cloud-soak-$t" || exit 84 ;;
  *) exit 2 ;;
  esac
done
`

// canaryArgv builds the guest command for a list of operations.
func canaryArgv(ops ...string) []string {
	return append([]string{"/bin/sh", "-c", canaryScript, "agents-cloud-soak"}, ops...)
}

// marker is the harness's record of one marker: the generation the guest must
// hold and its content's SHA-256. pend is set while a rotation's outcome is
// unknown (its command failed): the guest holds the committed content or
// pend's. The next rotation writes pend's content again rather than new
// content, so the guest never holds anything but those two.
type marker struct {
	gen  uint64
	sha  string
	pend *rotation
}

// rotation is new content of a marker. Its content stays in memory and
// guest argv; it is never recorded.
type rotation struct {
	gen          uint64
	sha, content string
}

func newRotation(gen uint64) *rotation {
	content, sha := markerContent(gen)
	return &rotation{gen: gen, sha: sha, content: content}
}

// verifyArgs are the GEN SHA ALT arguments of a verify operation.
func (k marker) verifyArgs() []string {
	alt := "-"
	if k.pend != nil {
		alt = k.pend.sha
	}
	return []string{strconv.FormatUint(k.gen, 10), k.sha, alt}
}

// next is the content a rotation of k writes: the pending content, or new
// content of generation gen().
func (k marker) next(gen func() uint64) *rotation {
	if k.pend != nil {
		return k.pend
	}
	return newRotation(gen())
}

// settle records a rotation's outcome: on success the guest holds w.
func (k marker) settle(w *rotation, ok bool) marker {
	if ok {
		return marker{gen: w.gen, sha: w.sha}
	}
	return marker{gen: k.gen, sha: k.sha, pend: w}
}

// diskMarker is one disk marker at a guest path.
type diskMarker struct {
	path string
	marker
}

// machineCanary is the harness's record of a machine's canaries. gen is the
// highest generation issued for the machine (or, for a restored machine,
// for the snapshot it came from); it only grows. A disk marker list is nil
// until planted; ram (the process token) is "" while no RAM canary is live,
// and ramFile records the tmpfs file of a live one.
type machineCanary struct {
	gen     uint64
	disk    []diskMarker
	ram     string
	ramFile marker
}

// clone copies c; a rotation is never modified once made, so markers may
// share one.
func (c machineCanary) clone() machineCanary {
	c.disk = append([]diskMarker(nil), c.disk...)
	return c
}

func randomToken() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// markerContent is new random content of generation gen and its SHA-256.
func markerContent(gen uint64) (content, sha string) {
	content = "g" + strconv.FormatUint(gen, 10) + "-" + randomToken()
	sum := sha256.Sum256([]byte(content))
	return content, hex.EncodeToString(sum[:])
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

// nextGen issues m's next generation.
func (r *Runner) nextGen(m *fleetMachine) uint64 {
	r.fleet.mu.Lock()
	defer r.fleet.mu.Unlock()
	m.canary.gen++
	return m.canary.gen
}

// plantDisk writes fresh disk markers into m and remembers their hashes.
func (r *Runner) plantDisk(ctx context.Context, w int, step string, m *fleetMachine) {
	gen := r.nextGen(m)
	var ops []string
	var markers []diskMarker
	for _, p := range r.Cfg.StateCanary.DiskPaths {
		content, sha := markerContent(gen)
		ops = append(ops, "disk-write", p, content)
		markers = append(markers, diskMarker{path: p, marker: marker{gen: gen, sha: sha}})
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
	gen := r.nextGen(m)
	token := randomToken()
	content, sha := markerContent(gen)
	if r.canaryExec(ctx, w, ActionCanaryPlant, step, m, []string{"ram-plant", r.Cfg.StateCanary.RAMDirectory, token, content}) == nil {
		r.setCanary(m, func(c *machineCanary) { c.ram, c.ramFile = token, marker{gen: gen, sha: sha} })
	}
}

// verify checks m's disk markers and its live RAM canary, if any (a stop
// drops the RAM record, and a restored machine starts without one). It
// records nothing when m has no planted canary to check.
func (r *Runner) verify(ctx context.Context, w int, step string, m *fleetMachine) error {
	c := r.canaryOf(m)
	var ops []string
	for _, d := range c.disk {
		ops = append(append(ops, "disk-verify", d.path), d.verifyArgs()...)
	}
	if c.ram != "" {
		ops = append(append(append(ops, "ram-verify", r.Cfg.StateCanary.RAMDirectory), c.ramFile.verifyArgs()...), c.ram)
	}
	if len(ops) == 0 {
		return nil
	}
	return r.canaryExec(ctx, w, ActionCanaryVerify, step, m, ops)
}

// rotate replaces every marker of m that the preceding successful verify
// checked (its disk markers and, unless a restart dropped it, its live RAM
// canary file) with new content of a new generation, so that a later check
// tells the latest state from an older one. On success the new generation
// becomes the one to expect. On failure the guest may hold either content,
// so the next check accepts the newer one too while still counting
// anything below the committed generation as a rollback, and the next
// rotation writes that same newer content again.
func (r *Runner) rotate(ctx context.Context, w int, step string, m *fleetMachine) {
	c := r.canaryOf(m)
	if len(c.disk) == 0 && c.ram == "" {
		return
	}
	var gen uint64
	issue := func() uint64 {
		if gen == 0 {
			gen = r.nextGen(m)
		}
		return gen
	}
	var ops []string
	disk := make([]*rotation, len(c.disk))
	for i, d := range c.disk {
		disk[i] = d.next(issue)
		ops = append(ops, "disk-write", d.path, disk[i].content)
	}
	var ram *rotation
	if c.ram != "" {
		ram = c.ramFile.next(issue)
		ops = append(ops, "ram-write", r.Cfg.StateCanary.RAMDirectory, ram.content)
	}
	ok := r.canaryExec(ctx, w, ActionCanaryRotate, step, m, ops) == nil
	r.setCanary(m, func(cur *machineCanary) {
		for i := range cur.disk {
			cur.disk[i].marker = cur.disk[i].settle(disk[i], ok)
		}
		if cur.ram != "" {
			cur.ramFile = cur.ramFile.settle(ram, ok)
		}
	})
}

func (r *Runner) canaryOf(m *fleetMachine) machineCanary {
	r.fleet.mu.Lock()
	defer r.fleet.mu.Unlock()
	return m.canary.clone()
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

// afterStopStart verifies the disk markers after a cold restart, rotates
// them and plants a new RAM canary, since the restart lost the old one by
// design.
func (r *Runner) afterStopStart(ctx context.Context, w int, m *fleetMachine) {
	if !r.canaryOn() {
		return
	}
	// The stop already dropped the RAM canary record (actAs).
	if r.verify(ctx, w, "stop_start", m) != nil {
		return
	}
	r.rotate(ctx, w, "stop_start", m)
	r.plantRAM(ctx, w, "stop_start", m)
}

// afterCheckpointCycle verifies disk markers and the RAM canary after
// resume, then rotates them.
func (r *Runner) afterCheckpointCycle(ctx context.Context, w int, m *fleetMachine) {
	if !r.canaryOn() {
		return
	}
	if r.verify(ctx, w, "checkpoint_cycle", m) != nil {
		return
	}
	r.rotate(ctx, w, "checkpoint_cycle", m)
}

// captureSnapshot records, for a snapshot of m, the disk markers m holds
// now. m is stopped and claimed, so its record cannot change before the
// snapshot is taken. Without canaries nothing is recorded.
func (r *Runner) captureSnapshot(m *fleetMachine) *machineCanary {
	if !r.canaryOn() {
		return nil
	}
	c := r.canaryOf(m)
	c.ram, c.ramFile = "", marker{}
	return &c
}

// afterRestore verifies, in the restored machine, the disk markers its
// snapshot captured, rotates them and gives the machine its own RAM canary.
func (r *Runner) afterRestore(ctx context.Context, w int, snapshot string, restored *fleetMachine) {
	if !r.canaryOn() {
		return
	}
	r.fleet.mu.Lock()
	captured := r.fleet.snapCanary[snapshot]
	r.fleet.mu.Unlock()
	if captured == nil {
		return
	}
	r.setCanary(restored, func(c *machineCanary) { *c = captured.clone() })
	if r.verify(ctx, w, "snapshot_restore", restored) != nil {
		return
	}
	r.rotate(ctx, w, "snapshot_restore", restored)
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
	// Rotated and RotateFailures count canary_rotate events.
	Rotated        int `json:"rotated"`
	RotateFailures int `json:"rotate_failures"`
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
		case ActionCanaryRotate:
			if e.Outcome == "success" {
				s.Rotated++
			} else {
				s.RotateFailures++
			}
		case ActionCanaryVerify:
			// A contradictory success must not erase a typed loss.
			if e.Outcome == "success" && e.Error == "" {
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
