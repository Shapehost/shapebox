package createkill

import (
	"errors"
	"os"
	"os/signal"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ccycv/agents-cloud/internal/hostpath"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// Identity is the install identity the payload binds to. BootID binds the
// run to one boot: LW4 never reboots lab02.
type Identity struct {
	MachineID   string `json:"machine_id"`
	ProductUUID string `json:"product_uuid"`
	BootID      string `json:"boot_id"`
}

func (i Identity) complete() bool { return i.MachineID != "" && i.ProductUUID != "" && i.BootID != "" }

// Host is everything Trigger touches. Besides reads, its only effects are
// WriteControl on one unit cgroup's cgroup.freeze and one Kill.
type Host interface {
	Reader
	WriteControl(path, value string) error
	Euid() int
	Identity() (Identity, error)
	// Show returns systemctl show properties of unit.
	Show(unit string) (map[string]string, error)
	// ProcCgroup returns the cgroup v2 path of pid ("0::" stripped).
	ProcCgroup(pid int) (string, error)
	// Kill opens a pidfd of pid, runs verify while the pidfd pins the
	// process, and sends SIGKILL through the pidfd only if verify is nil.
	Kill(pid int, verify func() error) error
	// Now is CLOCK_MONOTONIC, comparable to systemd's *TimestampMonotonic.
	Now() time.Duration
	Sleep(time.Duration)
}

// Request is one trigger invocation.
type Request struct {
	RunID, Confirm string
	Expect         Identity
	Kill           string
	Target         string // "helper" or "node"
	Operation      string
	Command        string // K1 only
	Workspace      string
	NodeState      string // node rows only
	Timeout        time.Duration
}

// Decisions.
const (
	Killed = "killed"
)

// Receipt is the JSON the trigger prints.
type Receipt struct {
	Schema       string            `json:"schema"`
	RunID        string            `json:"run_id"`
	Kill         string            `json:"kill"`
	Unit         string            `json:"unit"`
	Operation    string            `json:"operation"`
	Owner        string            `json:"owner,omitempty"`
	Command      string            `json:"command,omitempty"`
	Host         Identity          `json:"host"`
	Decision     string            `json:"decision"`
	UnitBefore   map[string]string `json:"unit_before,omitempty"`
	MarkerAtMS   int64             `json:"marker_at_ms,omitempty"`
	Froze        bool              `json:"froze"`
	FrozenMS     int64             `json:"frozen_ms,omitempty"`
	Observed     *Observation      `json:"observed,omitempty"`
	InboxCommand *Record           `json:"inbox_command,omitempty"`
	InboxReceipt *Record           `json:"inbox_receipt,omitempty"`
	InboxEmpty   []Record          `json:"inbox_incomplete,omitempty"`
	Supervisor   []int             `json:"supervisor_procs,omitempty"`
	StepReached  int               `json:"step_reached"`
	KilledPID    int               `json:"killed_pid,omitempty"`
	KillProof    map[string]string `json:"kill_proof,omitempty"`
	KillProved   bool              `json:"kill_proved"`
	FreezeAfter  string            `json:"freeze_after,omitempty"`
	Errors       []string          `json:"errors,omitempty"`
}

// ErrRefused wraps every pre-check refusal; nothing was frozen or signalled.
var ErrRefused = errors.New("refused")

var runID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{5,62}$`)

// MinUptime paces kills: five helper starts in 300 s trip StartLimitBurst=5
// (internal/serviceinstall/units.go:58), so a unit must have been active
// for at least 70 s.
const MinUptime = 70 * time.Second

// MaxFreeze is the runbook's freeze bound; the kill decision must be taken
// within killDeadline of the freeze write.
const (
	MaxFreeze    = 5 * time.Second
	killDeadline = 4 * time.Second
	pollEvery    = 2 * time.Millisecond
)

func refuse(r *Receipt, why string) (*Receipt, error) {
	r.Decision = "refused:" + why
	return r, errors.Join(ErrRefused, errors.New(why))
}

func unitCgroup(cgroupRoot, unit string) string {
	rel := strings.TrimPrefix(cgroupRoot, "/sys/fs/cgroup")
	if unit == HelperUnit {
		return rel + "/supervisor"
	}
	return strings.TrimSuffix(rel, "/"+HelperUnit) + "/" + NodeUnit
}

func mainPID(p map[string]string) int {
	n, e := strconv.Atoi(p["MainPID"])
	if e != nil || n <= 1 {
		return 0
	}
	return n
}

// Trigger runs one kill point. It returns a receipt in every case; the error
// is non-nil for a refusal or an incomplete kill proof. A miss ("missed:…")
// is not an error: nothing was signalled and the helper was thawed.
func Trigger(h Host, q Request) (*Receipt, error) {
	r := &Receipt{Schema: "lw4-create-kill/v1", RunID: q.RunID, Kill: q.Kill, Operation: q.Operation, Command: q.Command}
	k, ok := Kills[q.Kill]
	switch {
	case !runID.MatchString(q.RunID) || q.Confirm != q.RunID:
		return refuse(r, "lab_confirm")
	case !ok:
		return refuse(r, "unknown_kill")
	case q.Target != map[string]string{HelperUnit: "helper", NodeUnit: "node"}[k.Target]:
		return refuse(r, "target_differs_from_row")
	case hostpath.ID(q.Operation) != nil:
		return refuse(r, "operation")
	case k.Inbox != (q.Command != ""):
		return refuse(r, "command_only_for_inbox_row")
	case k.Target == NodeUnit && q.NodeState == "" || k.Target == HelperUnit && q.NodeState != "":
		return refuse(r, "node_state_only_for_node_rows")
	case q.Timeout <= 0 || q.Timeout > 10*time.Minute:
		return refuse(r, "timeout")
	case h.Euid() != 0:
		return refuse(r, "not_root")
	}
	r.Unit = k.Target
	id, e := h.Identity()
	r.Host = id
	if e != nil || !q.Expect.complete() || id != q.Expect {
		return refuse(r, "install_identity")
	}
	names, e := NewNames(q.Workspace, q.Operation, "")
	if e != nil {
		return refuse(r, "names")
	}
	var cmdPath, receiptPath, inboxDir string
	if k.Inbox {
		if cmdPath, receiptPath, e = InboxNames(q.NodeState, q.Command); e != nil {
			return refuse(r, "inbox_names")
		}
	}
	if k.Target == NodeUnit {
		if inboxDir, e = InboxDir(q.NodeState); e != nil {
			return refuse(r, "inbox_names")
		}
	}
	before, e := h.Show(k.Target)
	if e != nil {
		return refuse(r, "unit_show")
	}
	r.UnitBefore = before
	pid := mainPID(before)
	enter, e := strconv.ParseInt(before["ActiveEnterTimestampMonotonic"], 10, 64)
	switch {
	case before["ActiveState"] != "active" || before["SubState"] != "running" || pid == 0:
		return refuse(r, "unit_not_running")
	case e != nil || enter <= 0 || h.Now()-time.Duration(enter)*time.Microsecond < MinUptime:
		return refuse(r, "unit_pacing")
	}
	wantCgroup := unitCgroup(hostruntime.DelegatedCgroupRoot, k.Target)
	// The frozen cgroup: the helper's supervisor (VMMs are elsewhere), or the
	// node unit's own cgroup (runbook G1 items 3 and 6).
	frozenCG := names.Supervisor
	if k.Target == NodeUnit {
		frozenCG = "/sys/fs/cgroup" + wantCgroup
	}
	freeze, events := frozenCG+"/cgroup.freeze", frozenCG+"/cgroup.events"
	if b, e := h.ReadFile(freeze, 16); e != nil || strings.TrimSpace(string(b)) != "0" {
		return refuse(r, "cgroup_not_thawed")
	}
	if cg, e := h.ProcCgroup(pid); e != nil || cg != wantCgroup {
		return refuse(r, "main_pid_cgroup")
	}

	start := h.Now()
	deadline := start + q.Timeout
	var o Observation
	observe := func() bool {
		if names.Owner == "" && ReadRecord(h, names.Route).State == Complete {
			owner, e := routeOwner(h, names)
			if e != nil || hostpath.ID(owner) != nil {
				return false
			}
			if names, e = NewNames(q.Workspace, q.Operation, owner); e != nil {
				return false
			}
			r.Owner = owner
		}
		o = Observe(h, names)
		return true
	}
	inbox := func() (Record, Record) { return ReadRecord(h, cmdPath), ReadRecord(h, receiptPath) }
	for {
		if !observe() {
			return refuse(r, "route_owner")
		}
		if k.Inbox {
			c, rc := inbox()
			if rc.State != Absent {
				r.InboxCommand, r.InboxReceipt = &c, &rc
				r.Decision = "missed:passed"
				return r, nil
			}
			if c.State == Complete {
				r.InboxCommand, r.InboxReceipt = &c, &rc
				break
			}
		} else if k.marker(o) {
			break
		} else if o.Reached() > k.MaxStep {
			r.Observed, r.StepReached = &o, o.Reached()
			r.Decision = "missed:passed"
			return r, nil
		}
		if h.Now() > deadline {
			r.Observed, r.StepReached = &o, o.Reached()
			r.Decision = "missed:timeout"
			return r, nil
		}
		h.Sleep(pollEvery)
	}
	r.MarkerAtMS = int64((h.Now() - start) / time.Millisecond)
	if k.After > 0 {
		h.Sleep(k.After)
	}

	verify := func() error {
		p, e := h.Show(k.Target)
		if e != nil || mainPID(p) != pid {
			return errors.New("main pid changed")
		}
		if cg, e := h.ProcCgroup(pid); e != nil || cg != wantCgroup {
			return errors.New("main pid left its cgroup")
		}
		return nil
	}
	killed := false
	kill := func() {
		if killed {
			return
		}
		killed = true
		if e := h.Kill(pid, verify); e != nil {
			r.Decision = "missed:pid"
			r.Errors = append(r.Errors, "kill: "+e.Error())
			return
		}
		r.Decision, r.KilledPID = Killed, pid
	}

	// Hold off SIGINT, SIGTERM, SIGHUP and SIGQUIT from just before the
	// freeze until after the thaw: their default action would end the process
	// without running the deferred thaw and leave the cgroup frozen. A signal
	// received in the window cancels the kill and fails the run.
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	defer signal.Stop(sigs)
	interrupted := func() bool {
		select {
		case <-sigs:
			return true
		default:
			return false
		}
	}
	thawed := false
	var t0 time.Duration
	thaw := func() {
		if thawed {
			return
		}
		thawed = true
		if e := h.WriteControl(freeze, "0"); e != nil && thawState(h, freeze) != "gone" {
			r.Errors = append(r.Errors, "thaw: "+e.Error())
		}
		r.FrozenMS = int64((h.Now() - t0) / time.Millisecond)
	}
	// Registered before the freeze write, so even a panic between the
	// write and the decision thaws.
	defer thaw()
	r.Froze = true
	t0 = h.Now()
	if e := h.WriteControl(freeze, "1"); e != nil {
		r.Errors = append(r.Errors, "freeze: "+e.Error())
	}
	if r.Decision = awaitFrozen(h, events, t0); r.Decision == "" {
		if k.Target == HelperUnit {
			r.Decision = decideHelper(h, k, names, &o, r, pid, observe)
		} else {
			r.Decision = decideNode(h, k, &o, r, q.NodeState, inboxDir, inbox, observe)
		}
	}
	if r.Decision == "" && h.Now()-t0 > killDeadline {
		r.Decision = "missed:deadline"
	}
	if r.Decision == "" && interrupted() {
		r.Decision = "missed:signal"
	}
	if r.Decision == "" {
		// cgroup v2 delivers SIGKILL to a frozen task (runbook G1 item 7).
		kill()
	}
	thaw()
	if h.Now()-t0 > MaxFreeze {
		r.Errors = append(r.Errors, "freeze exceeded 5s")
	}
	signal.Stop(sigs)
	if r.Decision == "missed:signal" || interrupted() {
		r.Errors = append(r.Errors, "signal received while frozen")
	}
	if r.Decision != Killed {
		// A miss is not an error, but a cgroup left frozen is.
		r.FreezeAfter = thawState(h, freeze)
		var errs []error
		if r.FreezeAfter != "0" && r.FreezeAfter != "gone" {
			errs = append(errs, errors.New("cgroup still frozen after the thaw"))
		}
		if r.Decision == "missed:signal" {
			errs = append(errs, errors.New("signal received while frozen"))
		}
		return r, errors.Join(errs...)
	}
	return r, proveKill(h, k.Target, pid, r, freeze)
}

// thawState reads cgroup.freeze: "0", "1", "gone" when the cgroup no longer
// exists (systemd removed the empty unit cgroup after the kill; nothing is
// frozen), or "unreadable".
func thawState(h Reader, freeze string) string {
	if st, e := h.Stat(freeze); e == nil && !st.Exists {
		return "gone"
	}
	b, e := h.ReadFile(freeze, 16)
	if e != nil {
		return "unreadable"
	}
	return strings.TrimSpace(string(b))
}

// awaitFrozen waits up to 1 s for cgroup.events to report frozen.
func awaitFrozen(h Host, events string, t0 time.Duration) string {
	for {
		b, e := h.ReadFile(events, 4096)
		if e == nil && strings.Contains("\n"+string(b), "\nfrozen 1") {
			return ""
		}
		if h.Now()-t0 >= time.Second {
			return "missed:freeze"
		}
		h.Sleep(pollEvery)
	}
}

// decideHelper returns "" when a frozen helper may be killed, or the miss.
func decideHelper(h Host, k Kill, names Names, o *Observation, r *Receipt, pid int, observe func() bool) string {
	if !observe() {
		return "missed:route_owner"
	}
	r.Observed, r.StepReached = o, o.Reached()
	procs, e := readProcs(h, names.Supervisor+"/cgroup.procs")
	r.Supervisor = procs
	switch w := o.Window(); {
	case w != "":
		return "missed:" + w
	case !k.marker(*o):
		return "missed:passed"
	case e != nil || len(procs) != 1 || procs[0] != pid:
		// Any process besides the helper: a child (ip, nft, a copy) in
		// flight, and an `ip netns add` child that survives the helper kill
		// is the LNX-18 race.
		return "missed:child"
	}
	return ""
}

// decideNode returns "" when a frozen node agent may be killed. Every inbox
// record must be complete: writeCommandImmutable creates before it writes,
// and one empty file fails the restarted agent's whole inbox read.
func decideNode(h Host, k Kill, o *Observation, r *Receipt, state, dir string, inbox func() (Record, Record), observe func() bool) string {
	if !observe() {
		return "missed:route_owner"
	}
	r.Observed, r.StepReached = o, o.Reached()
	d := readDir(h, dir)
	if d.Hostile {
		return "missed:hostile"
	}
	for _, name := range d.Names {
		kind := ".command.json"
		if strings.HasSuffix(name, ".receipt.json") {
			kind = ".receipt.json"
		}
		id := strings.TrimSuffix(name, kind)
		if !strings.HasSuffix(name, kind) || hostpath.ID(id) != nil {
			r.InboxEmpty = append(r.InboxEmpty, Record{Path: name, State: Hostile})
			continue
		}
		cmd, receipt, e := InboxNames(state, id)
		if e != nil {
			return "missed:hostile"
		}
		p := cmd
		if kind == ".receipt.json" {
			p = receipt
		}
		if rec := ReadRecord(h, p); rec.State != Complete {
			r.InboxEmpty = append(r.InboxEmpty, rec)
		}
	}
	if len(r.InboxEmpty) > 0 {
		return "missed:inbox"
	}
	if k.Inbox {
		r.StepReached = 1
		c, rc := inbox()
		r.InboxCommand, r.InboxReceipt = &c, &rc
		if c.State != Complete || rc.State != Absent {
			return "missed:passed"
		}
		return ""
	}
	if !k.marker(*o) {
		return "missed:passed"
	}
	return ""
}

func readProcs(h Reader, path string) ([]int, error) {
	b, e := h.ReadFile(path, 1<<16)
	if e != nil {
		return nil, e
	}
	var out []int
	for _, f := range strings.Fields(string(b)) {
		n, e := strconv.Atoi(f)
		if e != nil {
			return nil, e
		}
		out = append(out, n)
	}
	sort.Ints(out)
	return out, nil
}

// proveKill waits for systemd to record SIGKILL of pid (ExecMainCode=2
// CLD_KILLED, ExecMainStatus=9).
func proveKill(h Host, unit string, pid int, r *Receipt, freeze string) error {
	end := h.Now() + 15*time.Second
	for {
		p, e := h.Show(unit)
		if e == nil && p["ExecMainPID"] == strconv.Itoa(pid) && p["ExecMainCode"] == "2" && p["ExecMainStatus"] == "9" {
			r.KillProof, r.KillProved = p, true
			break
		}
		if h.Now() > end {
			r.KillProof = p
			r.Errors = append(r.Errors, "no systemd kill proof")
			return errors.New("kill not proved by systemd")
		}
		h.Sleep(50 * time.Millisecond)
	}
	r.FreezeAfter = thawState(h, freeze)
	if r.FreezeAfter != "0" && r.FreezeAfter != "gone" {
		return errors.New("cgroup still frozen after the kill")
	}
	return nil
}
