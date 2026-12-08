//go:build linux

package m3teardown

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/shapehost/shapebox/internal/idleexit"
)

// ---------- fake host ----------

type fakeHost struct {
	env      *Env
	cpAcct   AccountSpec
	id       HostIdentity
	units    map[string]UnitState
	procs    map[int]Process
	exeSHA   map[int]string
	extra    []Process
	residue  map[string]bool
	netns    []string
	mounts   []string
	fw       FirewallState
	fwd      string // prepared | rolled_back | interrupted
	drainErr error
	wsErr    error
	accounts map[string]AccountState
	running  []string
	// exits are the ServiceExit observations of unrelated services
	// (none: the unit is unknown); exitReads records every read.
	exits      map[string]idleexit.Observation
	exitReads  []string
	listening  bool
	sshdErr    error
	sshdDrift  bool // the fragment changes another account's settings
	catalog    DatabaseCatalog
	cp         ControlPlaneState
	tables     []string
	dumpBody   string
	listDrop   int
	stops      map[string]int
	recovers   int
	recoverBin []string // the vmctl paths step 03 executed, in order
	// wsDrained, when set, is plan's workspace drain (the real verifier
	// in TestR4DrainsPassOnPublishedREVS5Store); nil: wsErr.
	wsDrained  func() error
	reloads    int
	sshReloads int
	resets     map[string]int
	drops      []string
	lab        *fakeLab // M5 only
	// fwdExtra are host interfaces not in the boot's forwarding record
	// (the real check's first difference); fwdHeld is the live pool
	// allocation the held-network variant may exempt (nil: none active).
	fwdExtra   []string
	fwdHeld    *HeldNetwork
	heldChecks int

	// privsep models OpenSSH 9.6p1's privilege-separation directory check,
	// which sshd -t and -T run as root before they exit (fakeSSHDPrivsep).
	// The post-reset fixture sets it: a reboot cleared /run/sshd. sshdRuns
	// counts the sshd -t/-T calls that got past that check.
	privsep  bool
	sshdRuns int
	// unitHook, if set, runs before each Unit read (a state change between
	// two reads).
	unitHook func(name string)
}

func forwardingBefore() json.RawMessage {
	return json.RawMessage(`{"boot_id":"` + BootID + `","values":{"ip_forward":0}}`)
}
func forwardingTarget() json.RawMessage {
	return json.RawMessage(`{"boot_id":"` + BootID + `","values":{"ip_forward":1}}`)
}

const (
	cpPID     = 3001
	nodePID   = 3002
	helperPID = 3003
	pgPID     = 900
	storePID  = 1011
)

func newFakeHost(e *Env, cp AccountSpec) *fakeHost {
	h := &fakeHost{env: e, cpAcct: cp, id: HostIdentity{Hostname, VMUUID, BootID}, fwd: "prepared", stops: map[string]int{}, resets: map[string]int{}, residue: map[string]bool{}, listening: true}
	loaded := func(u, active, sub string, pid int, file string) UnitState {
		return UnitState{LoadState: "loaded", ActiveState: active, SubState: sub, MainPID: pid, FragmentPath: UnitDir + "/" + u, UnitFileState: file, NeedDaemonReload: "no"}
	}
	h.units = map[string]UnitState{
		CPUnit:          loaded(CPUnit, "active", "running", cpPID, "enabled"),
		NodeUnit:        loaded(NodeUnit, "active", "running", nodePID, "disabled"),
		HelperUnit:      loaded(HelperUnit, "active", "running", helperPID, "disabled"),
		NetworkUnit:     loaded(NetworkUnit, "active", "exited", 0, "static"),
		SSHUnit:         {LoadState: "loaded", ActiveState: "inactive", SubState: "dead", FragmentPath: "/usr/lib/systemd/system/ssh.service", UnitFileState: "disabled"},
		ObjectStoreUnit: {LoadState: "loaded", ActiveState: "active", SubState: "running", MainPID: storePID, FragmentPath: UnitDir + "/" + ObjectStoreUnit},
		PostgresUnit:    {LoadState: "loaded", ActiveState: "active", SubState: "running", MainPID: pgPID, FragmentPath: "/usr/lib/systemd/system/postgresql@.service"},
	}
	// The installed helper.json names the smoke profile (see
	// installedHelperConfig), so the real helper runs in its delegated
	// supervisor cgroup: HelperSupervisorCgroup, not the unit cgroup.
	ids := serviceIdentities(cp, true)
	mk := func(pid int, id ServiceIdentity) Process {
		return Process{PID: pid, PPID: 1, UIDs: []uint32{id.UID, id.UID, id.UID, id.UID}, GIDs: []uint32{id.GID, id.GID, id.GID, id.GID}, StartTicks: uint64(pid) * 10, Exe: id.Exe, Cmdline: id.Cmdline, Cgroup: id.Cgroup}
	}
	h.procs = map[int]Process{cpPID: mk(cpPID, ids[CPUnit]), nodePID: mk(nodePID, ids[NodeUnit]), helperPID: mk(helperPID, ids[HelperUnit])}
	// Written out, not taken from the code under test: where PrepareDelegatedCgroups
	// puts the real helper (the 2043a18d fixture copied the tool's expectation here).
	helper := h.procs[helperPID]
	helper.Cgroup = "/system.slice/agents-cloud-helper.service/supervisor"
	h.procs[helperPID] = helper
	h.exeSHA = map[int]string{cpPID: ControlPlaneSHA256, nodePID: runningAgentSHA256(), helperPID: runningAgentSHA256()}
	h.accounts = map[string]AccountState{}
	for _, a := range Accounts(cp) {
		h.accounts[a.Name] = expectedAccount(a)
	}
	h.running = []string{CPUnit, NodeUnit, HelperUnit, ObjectStoreUnit, PostgresUnit, "qemu-guest-agent.service"}
	h.catalog = DatabaseCatalog{DatabaseExists: true, RoleExists: true, DatabaseOwner: DatabaseRole, RoleLogin: true, RoleDatabases: []string{DatabaseName}, RoleMembership: []string{}}
	h.tables = []string{"machine_reservations", "machines", "nodes", "operations", "schema_migrations"}
	h.cp = ControlPlaneState{Nodes: []NodeRow{{ReservedNodeID, NodePool, "Revoked", true}}, Machines: 4, PublicTables: len(h.tables), SchemaMigrationsComplete: true}
	h.dumpBody = "PGDMP custom archive bytes"
	return h
}

func (h *fakeHost) Identity(context.Context) (HostIdentity, error) { return h.id, nil }
func (h *fakeHost) Unit(_ context.Context, n string) (UnitState, error) {
	if h.unitHook != nil {
		h.unitHook(n)
	}
	u, ok := h.units[n]
	if !ok {
		return u, errors.New("unknown unit")
	}
	return u, nil
}
func (h *fakeHost) Systemctl(_ context.Context, action, unit string) error {
	if !systemctlAllowed(action, unit) {
		return errors.New("systemctl action outside teardown scope")
	}
	switch action {
	case "stop":
		h.stops[unit]++
		u := h.units[unit]
		pid := u.MainPID
		// Like systemd, a stop leaves a failed unit failed until reset-failed.
		if u.ActiveState != "failed" {
			u.ActiveState, u.SubState = "inactive", "dead"
		}
		u.MainPID = 0
		if h.lab != nil && unit == HelperUnit && h.lab.helperClose != (UnitDetail{}) {
			// Like systemd, only an unsuccessful Result leaves the unit failed.
			if h.lab.helperClose.Result != "success" {
				u.ActiveState, u.SubState = "failed", "failed"
			}
			h.lab.details[HelperUnit] = h.lab.helperClose
		}
		h.units[unit] = u
		delete(h.procs, pid)
		h.running = remove(h.running, unit)
		if h.lab != nil && h.lab.onStop[unit] != nil {
			// What the unit's own shutdown does (the w3pp-e4 helper fences
			// its live VMM).
			h.lab.onStop[unit]()
		}
		switch unit {
		case HelperUnit:
			os.RemoveAll(h.env.path(HelperRuntimeDir))
		case NodeUnit:
			os.RemoveAll(h.env.path(NodeCredentials))
		case CPUnit:
			h.listening = false
		}
	case "reset-failed":
		h.resets[unit]++
		u := h.units[unit]
		if u.ActiveState == "failed" {
			u.ActiveState, u.SubState = "inactive", "dead"
			// Like systemd, reset-failed sets Result back to success,
			// clears the restart counter and keeps the main process's exit
			// code and status.
			if h.lab != nil {
				if d, ok := h.lab.details[unit]; ok {
					d.Result, d.NRestarts = "success", 0
					h.lab.details[unit] = d
				}
			}
		}
		h.units[unit] = u
	case "reload":
		h.sshReloads++
	case "daemon-reload":
		h.reloads++
		for _, n := range installUnits {
			u := h.units[n]
			if ok, _ := exists(h.env.path(UnitDir + "/" + n)); ok {
				u.LoadState, u.FragmentPath = "loaded", UnitDir+"/"+n
			} else {
				u.LoadState, u.FragmentPath, u.UnitFileState = "not-found", "", ""
			}
			u.NeedDaemonReload = "no"
			h.units[n] = u
		}
	}
	return nil
}
func remove(s []string, v string) []string {
	out := []string{}
	for _, x := range s {
		if x != v {
			out = append(out, x)
		}
	}
	return out
}
func (h *fakeHost) RunningServices(context.Context) ([]string, error) {
	out := append([]string(nil), h.running...)
	sort.Strings(out)
	return out, nil
}
func (h *fakeHost) ServiceExit(_ context.Context, name string) (idleexit.Observation, error) {
	h.exitReads = append(h.exitReads, name)
	if o, ok := h.exits[name]; ok {
		return o, nil
	}
	return idleexit.Observation{}, errors.New("systemctl show " + name + " failed: unit unknown")
}
func (h *fakeHost) Self() int { return 4000 }
func (h *fakeHost) Processes() ([]Process, error) {
	root := []uint32{0, 0, 0, 0}
	ps := []Process{
		{PID: 1, UIDs: root, GIDs: root, Exe: "/usr/lib/systemd/systemd", Cgroup: "/init.scope"},
		{PID: 3999, PPID: 1, UIDs: root, GIDs: root, Exe: "/usr/bin/bash", Cmdline: []string{"sh", "-c", "teardown"}, Cgroup: "/system.slice/qemu-guest-agent.service"},
		{PID: 4000, PPID: 3999, UIDs: root, GIDs: root, Exe: Stage + "/teardown/lab-m3-teardown", Cgroup: "/system.slice/qemu-guest-agent.service"},
		{PID: storePID, PPID: 1, UIDs: []uint32{ObjectStoreU, ObjectStoreU, ObjectStoreU, ObjectStoreU}, GIDs: []uint32{ObjectStoreU, ObjectStoreU, ObjectStoreU, ObjectStoreU}, Exe: "/usr/local/bin/agents-cloud-local-store-weed", Cmdline: strings.Fields(labObjectStoreArgv), Cgroup: "/system.slice/" + ObjectStoreUnit},
		{PID: pgPID, PPID: 1, UIDs: []uint32{113, 113, 113, 113}, GIDs: []uint32{120, 120, 120, 120}, Exe: "/usr/lib/postgresql/16/bin/postgres", Cmdline: []string{"/usr/lib/postgresql/16/bin/postgres", "-D", "/var/lib/postgresql/16/main"}, Cgroup: "/system.slice/system-postgresql.slice/" + PostgresUnit},
	}
	pids := []int{}
	for pid := range h.procs {
		pids = append(pids, pid)
	}
	sort.Ints(pids)
	for _, pid := range pids {
		ps = append(ps, h.procs[pid])
	}
	return append(ps, h.extra...), nil
}
func (h *fakeHost) ExeSHA256(pid int) (string, error) {
	if s, ok := h.exeSHA[pid]; ok {
		if _, live := h.procs[pid]; live {
			return s, nil
		}
	}
	return "", errors.New("no process")
}
func (h *fakeHost) CgroupResidue(cg string) (bool, bool, error) {
	for _, p := range h.procs {
		if cgroupUnder(p.Cgroup, cg) {
			return true, true, nil
		}
	}
	return h.residue[cg], h.residue[cg], nil
}
func (h *fakeHost) Netns() ([]string, error) { return h.netns, nil }
func (h *fakeHost) Mounts() ([]string, error) {
	return append([]string{"/", DataRoot}, h.mounts...), nil
}
func (h *fakeHost) Firewall(context.Context) (FirewallState, error) { return h.fw, nil }
func (h *fakeHost) Listening(port int) (bool, error) {
	return port == CPPort && h.listening, nil
}
func (h *fakeHost) ForwardingPrepared(context.Context) error {
	if h.fwd != "prepared" {
		return errors.New("not prepared")
	}
	if len(h.fwdExtra) > 0 {
		return fmt.Errorf("live forwarding state differs from the boot's completion record, first at interface %s, which is not in the record", h.fwdExtra[0])
	}
	return nil
}

// ForwardingPreparedExceptHeld models the held-network variant: only the
// active allocation held, and among the extra interfaces exactly its link.
func (h *fakeHost) ForwardingPreparedExceptHeld(_ context.Context, held string) (HeldNetwork, error) {
	h.heldChecks++
	if h.fwd != "prepared" {
		return HeldNetwork{}, errors.New("not prepared")
	}
	if h.fwdHeld == nil || h.fwdHeld.ID != held {
		return HeldNetwork{}, fmt.Errorf("the held network allocation %s is not exactly the product's", held)
	}
	seen := false
	for _, n := range h.fwdExtra {
		if n != h.fwdHeld.HostLink {
			return HeldNetwork{}, fmt.Errorf("first at interface %s, which is not in the record", n)
		}
		seen = true
	}
	if !seen {
		return HeldNetwork{}, fmt.Errorf("the held allocation's host link %s is not on the host", h.fwdHeld.HostLink)
	}
	return *h.fwdHeld, nil
}
func (h *fakeHost) ForwardingRolledBack(context.Context) (json.RawMessage, error) {
	if h.fwd != "rolled_back" {
		return nil, errors.New("not rolled back")
	}
	return forwardingBefore(), nil
}
func (h *fakeHost) ObserveForwarding(context.Context) (json.RawMessage, error) {
	if h.fwd == "cold" {
		// The post-reset fixture: the boot defaults (m5_cold.go).
		return h.lab.coldFwd, nil
	}
	if h.fwd == "rolled_back" {
		return forwardingBefore(), nil
	}
	return forwardingTarget(), nil
}
func (h *fakeHost) RuntimeDrained(context.Context) error {
	if h.lab != nil && h.lab.runtimeDrained != nil {
		return h.lab.runtimeDrained()
	}
	return h.drainErr
}
func (h *fakeHost) WorkspaceDrained(context.Context) error {
	if h.wsDrained != nil {
		return h.wsDrained()
	}
	return h.wsErr
}
func (h *fakeHost) NetworkRecover(_ context.Context, exe string) ([]byte, error) {
	h.recovers++
	h.recoverBin = append(h.recoverBin, exe)
	// The real host executes only these two paths (host_linux.go).
	if exe != VMCTL && (StagedVMCTL == "" || exe != StagedVMCTL) {
		return nil, errors.New("refusing to execute " + exe)
	}
	if h.units[NodeUnit].ActiveState != "inactive" || h.units[HelperUnit].ActiveState != "inactive" || h.fwd != "prepared" {
		return nil, errors.New("network-recover refused")
	}
	dir := h.env.path(NetworkJournal + "/" + BootID)
	if err := os.WriteFile(dir+"/rollback.json", []byte(`{"version":1,"config_sha256":"x"}`), 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(dir+"/rolled-back.json", []byte("{\"version\":1}\n"), 0o600); err != nil {
		return nil, err
	}
	h.fwd = "rolled_back"
	return []byte(`{"scope":"owned_same_boot_forwarding","status":"rolled_back"}` + "\n"), nil
}
func (h *fakeHost) Account(_ context.Context, spec AccountSpec) (AccountState, error) {
	if !fixedAccount(spec) {
		return AccountState{}, errors.New("account outside teardown scope")
	}
	b, _ := json.Marshal(h.accounts[spec.Name])
	var a AccountState
	json.Unmarshal(b, &a)
	return a, nil
}
func (h *fakeHost) PasswdNames(context.Context) ([]string, error) {
	out := []string{"daemon", "root", "ubuntu"}
	for n, a := range h.accounts {
		if a.User != nil {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out, nil
}
func (h *fakeHost) RemoveAccount(_ context.Context, kind, name string) error {
	if !fixedAccountName(name) {
		return errors.New("account action outside teardown scope")
	}
	a := h.accounts[name]
	switch kind {
	case "user":
		if a.User == nil {
			return errors.New("userdel: no user")
		}
		a.User, a.UIDNames, a.PrimaryGroupUsers = nil, nil, nil
		if name == ForwardUser || name == CPUser { // USERGROUPS_ENAB removes the matching private group
			a.Group, a.GIDNames = nil, nil
		}
	case "group":
		if a.Group == nil {
			return errors.New("groupdel: no group")
		}
		a.Group, a.GIDNames = nil, nil
	default:
		return errors.New("bad kind")
	}
	h.accounts[name] = a
	return nil
}

// fakeSSHDPrivsep is sshd.c main()'s check (OpenSSH V_9_6_P1, lines
// 1981-1997), which privsep_chroot (sshd run as root) makes it run in -t and
// -T modes too: stat() (following a symlink) of /run/sshd must give a
// directory owned by uid 0 and not group or world writable. The messages are
// the ones lab02's sshd printed (MC-R r3 plan stderr) and the 30 November
// probe of openssh-server 1:9.6p1-3ubuntu13.20 printed, exit status 255.
func (h *fakeHost) fakeSSHDPrivsep() error {
	if !h.privsep {
		return nil
	}
	var st unix.Stat_t
	if err := unix.Stat(h.env.path(RunSSHD), &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return errors.New("sshd -t failed: exit status 255: Missing privilege separation directory: /run/sshd")
	}
	if st.Uid != 0 || st.Mode&0o022 != 0 {
		return errors.New("sshd -t failed: exit status 255: /run/sshd must be owned by root and not group or world-writable.")
	}
	h.sshdRuns++
	return nil
}
func (h *fakeHost) SSHDTest(context.Context) error {
	if err := h.fakeSSHDPrivsep(); err != nil {
		return err
	}
	return h.sshdErr
}
func (h *fakeHost) SSHDEffective(_ context.Context, user, addr string) ([]string, error) {
	if err := h.fakeSSHDPrivsep(); err != nil {
		return nil, err
	}
	lines := []string{"allowtcpforwarding yes", "permittty yes", "user " + user + "@" + addr}
	if h.sshdDrift {
		if ok, _ := exists(h.env.path(SSHDFragment)); ok && user == "ubuntu" {
			lines = append(lines, "x11forwarding no")
		}
	}
	return lines, nil
}
func (h *fakeHost) Catalog(context.Context) (DatabaseCatalog, error) {
	c := h.catalog
	c.RoleDatabases = append([]string{}, h.catalog.RoleDatabases...)
	return c, nil
}
func (h *fakeHost) ControlPlane(context.Context) (ControlPlaneState, error) {
	if !h.catalog.DatabaseExists {
		return ControlPlaneState{}, errors.New("database missing")
	}
	b, _ := json.Marshal(h.cp)
	var s ControlPlaneState
	json.Unmarshal(b, &s)
	return s, nil
}
func (h *fakeHost) DumpDatabase(_ context.Context, w io.Writer) error {
	if !h.catalog.DatabaseExists {
		return errors.New("pg_dump: database missing")
	}
	_, err := io.WriteString(w, h.dumpBody)
	return err
}
func (h *fakeHost) DumpList(_ context.Context, path string) ([]byte, error) {
	if filepath.Dir(path) != h.env.path(StateDir) {
		return nil, errors.New("dump path outside teardown scope")
	}
	var b strings.Builder
	b.WriteString(";\n; Archive created at 2026-11-18\n;\n")
	for i, t := range h.tables[h.listDrop:] {
		fmt.Fprintf(&b, "%d; 1259 %d TABLE public %s %s\n", 200+i, 16400+i, t, DatabaseRole)
	}
	for i, t := range h.tables[h.listDrop:] {
		fmt.Fprintf(&b, "%d; 0 %d TABLE DATA public %s %s\n", 3000+i, 16400+i, t, DatabaseRole)
	}
	return []byte(b.String()), nil
}
func (h *fakeHost) DropDatabase(_ context.Context, kind string) error {
	h.drops = append(h.drops, kind)
	switch kind {
	case "database":
		if h.catalog.Connections != 0 {
			return errors.New("database in use")
		}
		h.catalog.DatabaseExists, h.catalog.DatabaseOwner, h.catalog.RoleDatabases = false, "", []string{}
	case "role":
		h.catalog.RoleExists, h.catalog.RoleLogin = false, false
	default:
		return errors.New("database action outside teardown scope")
	}
	return nil
}

// ---------- fixture ----------

type fixture struct {
	t        *testing.T
	in       *Installation // the fixture's copy of the selected installation, with synthetic pins
	env      *Env
	host     *fakeHost
	cp       AccountSpec
	ticket   string
	pubB64   string
	receipts map[string]map[string]any
	// vmctlSHA is the staged step-03 vmctl's pin plan takes
	// (TakesStagedVMCTL; "" otherwise).
	vmctlSHA string
}

func (f *fixture) dir(p string, mode os.FileMode) {
	f.t.Helper()
	if err := os.MkdirAll(f.env.path(p), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Chmod(f.env.path(p), mode); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) file(p, content string, mode os.FileMode) string {
	f.t.Helper()
	os.MkdirAll(filepath.Dir(f.env.path(p)), 0o755)
	if err := os.WriteFile(f.env.path(p), []byte(content), mode); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Chmod(f.env.path(p), mode); err != nil {
		f.t.Fatal(err)
	}
	return digest([]byte(content))
}

func (f *fixture) chown(p string, uid, gid int) {
	f.t.Helper()
	if err := os.Lchown(f.env.path(p), uid, gid); err != nil {
		f.t.Fatal(err)
	}
}

func setPin(t *testing.T, p *string, v string) {
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

// pinOf is how the installation records a pin: the full value when its
// real pin is a full SHA-256, otherwise the report's 8-hex prefix.
func pinOf(real, sha string) string {
	if len(real) == 64 {
		return sha
	}
	return sha[:8]
}

func setReceiptPrefix(t *testing.T, name, v string) {
	old := ReceiptPrefixes[name]
	ReceiptPrefixes[name] = v
	t.Cleanup(func() { ReceiptPrefixes[name] = old })
}

func (f *fixture) writeJSON(p string, v any, mode os.FileMode) string {
	b, err := json.Marshal(v)
	if err != nil {
		f.t.Fatal(err)
	}
	return f.file(p, string(b)+"\n", mode)
}

// journalTime is the time of journal line i (of command): inside the
// installation's recorded window and its command's recorded run, or on its day.
func (f *fixture) journalTime(i int, command string) string {
	return lineTime(f.in, i, command)
}

// lineTime is a valid time for journal line i of command: three seconds per
// line from the window's start, or the command's recorded start when the
// installation recorded one.
func lineTime(in *Installation, i int, command string) string {
	start := "06:23:00"
	if in.JournalFrom != "" {
		start = "11:42:39"
	}
	if c, ok := in.CommandStarts[command]; ok {
		return in.Day + "T" + c + "Z"
	}
	at, _ := time.Parse("2006-01-02T15:04:05", in.Day+"T"+start)
	return at.Add(time.Duration(i*3) * time.Second).Format("2006-01-02T15:04:05Z")
}

// toolLine is a journal line in the install tool's byte form.
func toolLine(t testing.TB, m map[string]any) []byte {
	t.Helper()
	b, err := toolJournalLine(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// writeJournal writes the install journal with the given lines and binds the
// prefix pin to it when the installation recorded one.
func (f *fixture) writeJournal(lines []JournalLine) {
	var b strings.Builder
	for i, l := range lines {
		m := map[string]any{"command": l.Command, "kind": l.Kind, "target": l.Target, "time": f.journalTime(i, l.Command)}
		if l.Target == ticketSourceMarker {
			m["target"] = f.ticket
		}
		for k, v := range l.Extra {
			m[k] = v
		}
		b.Write(toolLine(f.t, m))
		b.WriteByte('\n')
	}
	os.Chmod(f.env.path(InstallJournal), 0o600)
	sha := f.file(InstallJournal, b.String(), 0o600)
	if f.in.JournalPrefix != "" {
		setPin(f.t, &JournalPrefix, sha[:8])
	}
}

func (f *fixture) writeReceipt(name string) {
	os.Chmod(f.env.path(InstallState+"/"+name+".json"), 0o600)
	os.Remove(f.env.path(InstallState + "/" + name + ".json"))
	setReceiptPrefix(f.t, name, pinOf(f.in.ReceiptPrefixes[name], f.writeJSON(InstallState+"/"+name+".json", f.receipts[name], 0o400)))
}

// newFixture builds the selected installation (see TestMain) on a temporary
// root, with the control-plane account at labCPID.
func newFixture(t *testing.T) *fixture { return newFixtureCP(t, labCPID) }

// newFixtureCP builds the selected installation with the control-plane
// account at the given system ID, as sysusers would have allocated it.
func newFixtureCP(t *testing.T, cpID uint32) *fixture {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root required for ownership fixtures; run in the bounded Linux container")
	}
	// A copy of the selected installation carries the synthetic pins.
	base := selected
	in := *base
	in.ReceiptPrefixes = map[string]string{}
	for k, v := range base.ReceiptPrefixes {
		in.ReceiptPrefixes[k] = v
	}
	root := t.TempDir()
	os.Chmod(root, 0o755)
	e := &Env{Root: root, Rename: renameNoReplace, MountID: mountID}
	cp := cpAccount(cpID, cpID)
	f := &fixture{t: t, in: &in, env: e, cp: cp, ticket: "/root/m3-upload/ticket"}
	if in.TicketSource != "" {
		f.ticket = in.TicketSource
	}
	raw := append([]byte{0, 0, 0, 0x0b}, []byte("ssh-ed25519")...)
	raw = append(raw, 0, 0, 0, 0x20)
	raw = append(raw, []byte(strings.Repeat("k", 32))...)
	f.pubB64 = base64.StdEncoding.EncodeToString(raw)
	pub := "ssh-ed25519 " + f.pubB64 + " operator\n"
	in.ToolSHA256 = digest([]byte("tool"))
	in.ToolTestSHA256 = digest([]byte("tool tests"))
	if in.ToolKeySHA256 != "" {
		in.ToolKeySHA256 = digest([]byte(pub))
	}
	in.ControlPlaneSHA256 = digest([]byte("cp-binary"))
	in.VMCTLSHA256 = digest([]byte("vmctl-binary"))
	in.NodeAgentSHA256 = digest([]byte("node-agent-binary"))
	in.FirecrackerSHA256 = digest([]byte("firecracker"))
	in.JailerSHA256 = digest([]byte("jailer"))
	in.CPUnitSHA256 = digest([]byte("[Unit]\ncontrol plane\n"))
	Use(&in)
	t.Cleanup(func() { Use(base) })

	for _, d := range []string{"/etc", UnitDir, WantsDir, "/etc/ssh", "/etc/ssh/sshd_config.d", "/opt", "/var", "/var/lib", DataRoot, "/run", "/run/credentials", "/root"} {
		f.dir(d, 0o755)
	}
	f.dir(LabRoot, 0o700)
	f.dir(Stage, 0o700)
	f.dir(DesktopImages, 0o755)
	f.dir(DataRoot+"/artifacts", 0o755)
	// The installation's release and candidate inputs, which stay.
	f.dir(in.Inputs[0]+"/extracted/bin", 0o755)
	f.file(in.Inputs[0]+"/extracted/bin/control-plane", "cp-binary", 0o755)
	f.dir(in.Inputs[1], 0o755)
	f.file(in.Inputs[1]+"/root.ext4", "root image", 0o644)
	f.file(in.Inputs[1]+"/build-manifest.json", "{}", 0o644)
	f.file("/etc/ssh/sshd_config.d/50-cloud-init.conf", "PasswordAuthentication no\n", 0o600)
	if err := os.Symlink("/usr/lib/systemd/system/ssh.service", e.path(WantsDir+"/ssh.service")); err != nil {
		t.Fatal(err)
	}
	f.file(UnitDir+"/"+ObjectStoreUnit, "[Unit]\nstore\n", 0o644)

	f.file(ToolDir+"/"+in.layout().ToolName, "tool", 0o400)
	os.Chmod(e.path(ToolDir), 0o700)
	f.host = newFakeHost(e, cp)
	e.Host = f.host
	if in.SSHActive {
		// ssh.service was active at route-account (19 November) and still is.
		f.host.units[SSHUnit] = UnitState{LoadState: "loaded", ActiveState: "active", SubState: "running", MainPID: 700, FragmentPath: "/usr/lib/systemd/system/ssh.service", UnitFileState: "enabled"}
	}

	// Route account.
	f.file(ToolDir+"/"+in.layout().KeyName, pub, os.FileMode(in.ToolKeyMode))
	f.dir(ForwardHome, 0o755)
	f.dir(ForwardHome+"/.ssh", 0o755)
	authLine := fmt.Sprintf("restrict,port-forwarding,permitopen=\"127.0.0.1:%d\",command=\"/usr/bin/false\" ssh-ed25519 %s %s\n", CPPort, f.pubB64, in.layout().KeyComment)
	authSHA := f.file(ForwardHome+"/.ssh/authorized_keys", authLine, 0o644)
	setPin(t, &AuthorizedKeyPrefix, pinOf(base.AuthorizedKeyPrefix, authSHA))
	if f.file(SSHDFragment, FragmentText, 0o644) != FragmentSHA256 {
		t.Fatal("fragment text pin")
	}

	// Control plane.
	f.file(UnitDir+"/"+CPUnit, "[Unit]\ncontrol plane\n", 0o644)
	if err := os.Symlink(UnitDir+"/"+CPUnit, e.path(WantsDir+"/"+CPUnit)); err != nil {
		t.Fatal(err)
	}
	f.dir(CPOpt+"/bin", 0o755)
	f.dir(CPOpt, 0o755)
	f.file(ControlPlaneExe, "cp-binary", 0o755)
	f.file(VMCTL, "vmctl-binary", 0o755)
	f.dir(CPEtc, 0o750)
	f.chown(CPEtc, 0, int(cp.GID))
	configSHA := f.file(CPConfig, `{"listen":"127.0.0.1:18443"}`, 0o640)
	f.chown(CPConfig, 0, int(cp.GID))
	caSHA := f.file(CPEtc+"/server-ca.pem", "server ca", 0o644)
	nodeCASHA := f.file(CPEtc+"/node-ca.pem", "node ca", 0o644)
	f.dir(CPPriv, 0o700)
	f.dir(CPPriv+"/node-ca", 0o700)
	certSHA := ""
	for name, content := range map[string]string{"database-url": "postgres://secret", "server.pem": "leaf", "server-key.pem": "leaf key", "node-ca/ca.pem": "node ca", "node-ca/ca-key.pem": "node ca key", "execution.key": "exec key", "bootstrap.token": "token"} {
		s := f.file(CPPriv+"/"+name, content, 0o600)
		if name == "server.pem" {
			certSHA = s
		}
		f.chown(CPPriv+"/"+name, int(cp.UID), int(cp.GID))
	}
	f.chown(CPPriv, int(cp.UID), int(cp.GID))
	f.chown(CPPriv+"/node-ca", int(cp.UID), int(cp.GID))
	f.dir(CADir, 0o700)
	for name, content := range map[string]string{"ca-key.pem": "ca key", "ca.pem": "server ca", "server.csr": "csr", "server.pem": "leaf", "server.ext": "ext"} {
		f.file(CADir+"/"+name, content, 0o600)
	}

	// Node inputs and runtime.
	f.dir(InputOpt, 0o755)
	f.file(InputOpt+"/node-agent", "node-agent-binary", 0o755)
	f.dir(InputEtc, 0o700)
	inputs := map[string]string{}
	for _, n := range []string{"node.json", "preflight.json", "runtime-trust.json", "smoke-profile.json", "services.json"} {
		inputs[n] = f.file(InputEtc+"/"+n, `{"input":"`+n+`"}`, 0o600)
	}
	if in.RelayProjectPercent != 0 {
		inputs["node.json"] = f.file(InputEtc+"/node.json", fmt.Sprintf(`{"input":"node.json","relay_project_percent":%d}`, in.RelayProjectPercent), 0o600)
	}
	inputs["server-ca.pem"] = f.file(InputEtc+"/server-ca.pem", "server ca", 0o644)
	inputs["node-ca.pem"] = f.file(InputEtc+"/node-ca.pem", "node ca", 0o644)
	f.file(InputEtc+"/ticket", "ticket secret", 0o600)
	setPin(t, &ServicePlanPrefix, pinOf(base.ServicePlanPrefix, f.file(InputEtc+"/service-plan.json", `{"plan":1}`, 0o600)))
	f.dir(RuntimeRoot, 0o700)
	f.file(RuntimeRoot+"/"+FirecrackerName, "firecracker", 0o555)
	f.file(RuntimeRoot+"/"+JailerName, "jailer", 0o555)
	f.dir(RuntimeRoot+"/workspace", 0o700)
	f.dir(RuntimeRoot+"/workspace/fleet", 0o700)
	f.dir(RuntimeRoot+"/workspace/persistent-network", 0o700)
	f.dir(RuntimeRoot+"/workspace/qualification", 0o700)
	f.file(RuntimeRoot+"/workspace/qualification/receipt.json", `{"cleanup_verified":true}`, 0o600)
	f.chown(RuntimeRoot+"/workspace/qualification/receipt.json", SmokeUID, SmokeUID)

	// Product service installation.
	release := ReleaseRoot + "/releases/" + NodeAgentSHA256 + "/node-agent" // the installed release (A)
	f.dir(ReleaseRoot+"/releases/"+NodeAgentSHA256, 0o755)
	f.dir(ReleaseRoot+"/releases", 0o755)
	f.dir(ReleaseRoot, 0o755)
	planSHA := strings.Repeat("c", 64)
	f.dir(ConfigRoot, 0o700)
	installed := map[string]string{
		release:                            f.file(release, "node-agent-binary", 0o555),
		NetworkConfig:                      f.file(NetworkConfig, `{"version":1,"data_dir":"`+DataRoot+`","plan_sha256":"`+planSHA+`"}`, 0o600),
		ConfigRoot + "/node.json":          f.file(ConfigRoot+"/node.json", `{"node":true}`, 0o600),
		ConfigRoot + "/helper.json":        f.file(HelperConfig, installedHelperConfig, 0o600),
		ConfigRoot + "/ticket":             f.file(ConfigRoot+"/ticket", "ticket secret", 0o600),
		ConfigRoot + "/smoke-profile.json": f.file(ConfigRoot+"/smoke-profile.json", `{"workspace":"`+RuntimeRoot+`/workspace"}`, 0o600),
		ConfigRoot + "/server-ca.pem":      f.file(ConfigRoot+"/server-ca.pem", "server ca", 0o600),
		ConfigRoot + "/node-ca.pem":        f.file(ConfigRoot+"/node-ca.pem", "node ca", 0o600),
		UnitDir + "/" + NodeUnit:           f.file(UnitDir+"/"+NodeUnit, "[Unit]\nnode\n", 0o644),
		UnitDir + "/" + HelperUnit:         f.file(UnitDir+"/"+HelperUnit, "[Unit]\nhelper\n", 0o644),
		UnitDir + "/" + NetworkUnit:        f.file(UnitDir+"/"+NetworkUnit, "[Unit]\nnetwork\n", 0o644),
	}
	f.dir(NodeState, 0o700)
	f.file(NodeState+"/identity.json", `{"node":"`+ReservedNodeID+`"}`, 0o600)
	f.chown(NodeState+"/identity.json", NodeUID, NodeGID)
	f.chown(NodeState, NodeUID, NodeGID)
	f.dir(MountTarget, 0o700)
	f.dir(ServiceJournal, 0o700)
	type rec struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256,omitempty"`
	}
	var list []rec
	for p, s := range installed {
		if p == ConfigRoot+"/ticket" {
			s = ""
		}
		list = append(list, rec{p, s})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Path < list[j].Path })
	f.writeJSON(ServiceJournal+"/intent.json", map[string]any{"version": 1, "plan_sha256": planSHA}, 0o600)
	f.writeJSON(ServiceJournal+"/complete.json", map[string]any{"version": 1, "plan_sha256": planSHA, "files": list, "state": rec{Path: NodeState}, "mount_target": rec{Path: MountTarget}}, 0o600)
	f.dir(NetworkJournal+"/"+BootID, 0o700)
	f.dir(NetworkJournal, 0o700)
	f.file(NetworkJournal+"/"+BootID+"/intent.json", `{"version":1}`, 0o600)
	f.file(NetworkJournal+"/"+BootID+"/complete.json", `{"version":1}`, 0o600)

	// Runtime directories of the running services.
	f.dir(HelperRuntimeDir, 0o750)
	f.dir(NodeCredentials, 0o700)

	// Install tool journal and receipts (the receipt shapes the tool writes).
	f.dir(InstallState, 0o700)
	sshWas := "inactive"
	if in.SSHActive {
		sshWas = "active"
	}
	node := map[string]any{"account": map[string]any{"name": NodeUser, "uid": NodeUID, "gid": NodeGID}, "reserved_node_id": ReservedNodeID, "node_agent_sha256": NodeAgentSHA256, "inputs": inputs, "ticket_source_removed": f.ticket, "enable_service": false}
	if in.RelayProjectPercent != 0 {
		node["relay_project_percent"] = in.RelayProjectPercent
	}
	f.receipts = map[string]map[string]any{
		"route-account": {"account": map[string]any{"name": ForwardUser, "uid": ForwardUID, "gid": ForwardGID, "home": ForwardHome, "shell": NoLogin}, "authorized_key_sha256": authSHA, "fragment": SSHDFragment, "fragment_sha256": FragmentSHA256, "run_sshd_created": in.runSSHDCreated(), "ssh_service_was": sshWas, "reloaded": in.SSHActive},
		"cp-prepare":    {"account": map[string]any{"name": CPUser, "uid": cp.UID, "gid": cp.GID}, "binaries": map[string]string{ControlPlaneExe: ControlPlaneSHA256, VMCTL: VMCTLSHA256}, "config_sha256": configSHA, "unit_sha256": CPUnitSHA256, "database": map[string]any{"role": DatabaseRole, "name": DatabaseName}, "server_ca_sha256": caSHA, "server_cert_sha256": certSHA, "node_ca_sha256": nodeCASHA, "started": false},
		"cp-start":      {"listener": "127.0.0.1:18443", "health": true},
		"node-prepare":  node,
	}
	for name := range f.receipts {
		f.writeReceipt(name)
	}
	f.writeJournal(ExpectedJournal())
	return f
}

// revokedHelperDown puts the helper unit into a no-process state.
func (f *fixture) revokedHelperDown(active, sub string) {
	f.t.Helper()
	u := f.host.units[HelperUnit]
	delete(f.host.procs, u.MainPID)
	u.ActiveState, u.SubState, u.MainPID = active, sub, 0
	f.host.units[HelperUnit] = u
	f.host.running = remove(f.host.running, HelperUnit)
	os.RemoveAll(f.env.path(HelperRuntimeDir))
}

// revokedNodeDown puts the node unit into one of the forms a revoked node
// agent leaves it in (no process; systemd removed its credentials).
func (f *fixture) revokedNodeDown(active, sub string) {
	f.t.Helper()
	u := f.host.units[NodeUnit]
	delete(f.host.procs, u.MainPID)
	u.ActiveState, u.SubState, u.MainPID = active, sub, 0
	f.host.units[NodeUnit] = u
	f.host.running = remove(f.host.running, NodeUnit)
	os.RemoveAll(f.env.path(NodeCredentials))
}

// installedHelperConfig has the shape vmctl node service-apply writes
// (generatedHelperConfig, internal/serviceinstall/apply.go at f0544afa and
// 85718976) for both installations' plans, which set smoke_profile_file. Values that do not
// affect the teardown are synthetic.
const installedHelperConfig = `{
  "allowed_uid": 61002,
  "preflight_config_file": "/etc/agents-cloud-services/preflight.json",
  "runtime_capacity": {"vcpu": 2},
  "runtime_trust_file": "/etc/agents-cloud-services/runtime-trust.json",
  "smoke_profile_file": "/etc/agents-cloud-services/smoke-profile.json",
  "socket_gid": 61002,
  "socket_path": "/run/agents-cloud-helper/helper.sock"
}`

// setHelperConfig rewrites the installed helper.json and the install
// journal's record of it, as if service-apply had written these bytes.
func (f *fixture) setHelperConfig(text string, withProfile bool) {
	f.t.Helper()
	sha := f.file(HelperConfig, text, 0o600)
	var done map[string]any
	b, err := os.ReadFile(f.env.path(ServiceJournal + "/complete.json"))
	if err != nil || json.Unmarshal(b, &done) != nil {
		f.t.Fatal("complete.json", err)
	}
	var files []any
	for _, x := range done["files"].([]any) {
		r := x.(map[string]any)
		switch r["path"] {
		case HelperConfig:
			r["sha256"] = sha
		case HelperSmokeProfile:
			if !withProfile {
				os.Remove(f.env.path(HelperSmokeProfile))
				continue
			}
		}
		files = append(files, r)
	}
	done["files"] = files
	os.Remove(f.env.path(ServiceJournal + "/complete.json"))
	f.writeJSON(ServiceJournal+"/complete.json", done, 0o600)
}

func (f *fixture) decision(nodeID string) {
	f.writeJSON(DecisionFile, RevocationDecision{Version: 1, NodeID: nodeID, Decision: decisionValue, Reason: "step 3 did not pass; revocation deferred", DecidedBy: "coordinator", Reference: "PR review"}, 0o600)
}

func (f *fixture) plan(rev, db string) (string, *Manifest, error) {
	return f.env.Plan(context.Background(), PlanOptions{BootID: BootID, Revocation: rev, Database: db, VMCTLSHA256: f.vmctlSHA})
}

func (f *fixture) mustPlan(rev, db string) string {
	f.t.Helper()
	sha, _, err := f.plan(rev, db)
	if err != nil {
		f.t.Fatal(err)
	}
	return sha
}

func (f *fixture) ino(p string) uint64 {
	f.t.Helper()
	r, _, err := f.env.stat(p)
	if err != nil {
		f.t.Fatal(err)
	}
	return r.Inode
}
