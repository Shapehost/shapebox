package createkill

import (
	"errors"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	tOP  = "0123456789abcdef0123456789abcdef"
	tOWN = "fedcba9876543210fedcba9876543210"
	tCMD = "aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbb"
	tWS  = "/var/lib/agents-cloud/helper"
	tNS  = "/var/lib/agents-cloud/service-agent"
	tRun = "lck-lw4-20261127"
	tCG  = "/sys/fs/cgroup/system.slice/agents-cloud-helper.service"
)

var tID = Identity{MachineID: "m1", ProductUUID: "p1", BootID: "b1"}

// fakeFS is a synthetic tree of regular files and directories.
type fakeFS struct {
	files   map[string][]byte
	dirs    map[string]bool
	hostile map[string]bool
}

func newFS() *fakeFS {
	return &fakeFS{files: map[string][]byte{}, dirs: map[string]bool{"/": true}, hostile: map[string]bool{}}
}

func (f *fakeFS) mkdir(p string) {
	for ; p != "/"; p = path.Dir(p) {
		f.dirs[p] = true
	}
}

func (f *fakeFS) put(p string, b string) {
	f.mkdir(path.Dir(p))
	f.files[p] = []byte(b)
}

func (f *fakeFS) Stat(p string) (Entry, error) {
	if f.hostile[p] {
		return Entry{}, errHostile
	}
	if b, ok := f.files[p]; ok {
		return Entry{Exists: true, Regular: true, Size: int64(len(b))}, nil
	}
	if f.dirs[p] {
		return Entry{Exists: true, Dir: true}, nil
	}
	return Entry{}, nil
}

func (f *fakeFS) ReadFile(p string, bound int64) ([]byte, error) {
	if f.hostile[p] {
		return nil, errHostile
	}
	b, ok := f.files[p]
	if !ok {
		return nil, errors.New("not found")
	}
	if int64(len(b)) > bound {
		return nil, errors.New("bound")
	}
	return append([]byte(nil), b...), nil
}

func (f *fakeFS) List(p string) ([]string, error) {
	if !f.dirs[p] {
		return nil, errors.New("not a directory")
	}
	var out []string
	for k := range f.files {
		if path.Dir(k) == p {
			out = append(out, path.Base(k))
		}
	}
	for k := range f.dirs {
		if k != "/" && path.Dir(k) == p {
			out = append(out, path.Base(k))
		}
	}
	sort.Strings(out)
	return out, nil
}

func names(owner string) Names {
	n, e := NewNames(tWS, tOP, owner)
	if e != nil {
		panic(e)
	}
	return n
}

// step lays out a create at step-map row s with complete records.
func step(f *fakeFS, s int, restricted bool) {
	n := names(tOWN)
	if s >= 3 {
		f.put(n.Route, `{"version":1,"owner":"`+tOWN+`","operation_id":"`+tOP+`","network_mode":"`+map[bool]string{true: "restricted_ipv4_egress", false: "isolated_no_nic"}[restricted]+`"}`)
	}
	if s >= 4 {
		f.mkdir(n.OwnerDir)
	}
	if s >= 5 {
		f.mkdir(n.JournalDir)
	}
	if s >= 6 {
		f.put(n.Intent, `{"id":"`+tOP+`"}`)
	}
	if s >= 7 {
		f.put(n.DisksDir+"/rootfs.ext4", "disk")
		f.mkdir(n.JailDir)
	}
	if s >= 8 {
		f.put(n.Netns, "ns")
		f.mkdir(n.Cgroup)
		f.put(n.Cgroup+"/cgroup.procs", "")
		if restricted {
			f.put(n.Claims[".active.json"], `{"id":"`+tOP+`"}`)
			f.put(n.HostVeth, "")
		}
	}
	if s >= 9 {
		f.put(n.Prepared, `{"id":"`+tOP+`"}`)
	}
	if s >= 10 {
		f.put(n.Launched, `{"id":"`+tOP+`"}`)
		f.put(n.Cgroup+"/cgroup.procs", "4242\n")
		f.put("/proc/4242/cmdline", "/jailer\x00--id\x00"+tOP+"\x00--exec-file\x00firecracker")
	}
	if s >= 12 {
		f.put(n.Started, `{"id":"`+tOP+`"}`)
	}
}

// fakeHost is a Host over a fakeFS with a scripted clock and units.
type fakeHost struct {
	*fakeFS
	euid     int
	id       Identity
	now      time.Duration
	show     map[string]map[string]string
	cgroups  map[int]string
	writes   []string
	onFreeze func()
	thawFail bool   // writes of "0" fail and leave the cgroup frozen
	killHook func() // runs after a kill (systemd removing the cgroup)
	killed   []int
	killErr  error
	noProof  bool
	freezeMS time.Duration // clock advance at freeze
	commands [][]string
	netLinks map[string]string // argv -> output
	metrics  string
}

func newHost() *fakeHost {
	h := &fakeHost{fakeFS: newFS(), euid: 0, id: tID, now: 1000 * time.Second,
		show: map[string]map[string]string{
			HelperUnit: {"MainPID": "100", "ActiveState": "active", "SubState": "running", "ActiveEnterTimestampMonotonic": strconv.FormatInt(int64(10*time.Second/time.Microsecond), 10), "ExecMainPID": "100", "ExecMainCode": "0", "ExecMainStatus": "0"},
			NodeUnit:   {"MainPID": "200", "ActiveState": "active", "SubState": "running", "ActiveEnterTimestampMonotonic": strconv.FormatInt(int64(10*time.Second/time.Microsecond), 10), "ExecMainPID": "200", "ExecMainCode": "0", "ExecMainStatus": "0"},
		},
		cgroups:  map[int]string{100: "/system.slice/agents-cloud-helper.service/supervisor", 200: "/system.slice/agents-cloud-node.service"},
		netLinks: map[string]string{},
	}
	sup := tCG + "/supervisor"
	h.put(sup+"/cgroup.freeze", "0\n")
	h.put(sup+"/cgroup.events", "populated 1\nfrozen 0\n")
	h.put(sup+"/cgroup.procs", "100\n")
	node := "/sys/fs/cgroup/system.slice/agents-cloud-node.service"
	h.put(node+"/cgroup.freeze", "0\n")
	h.put(node+"/cgroup.events", "populated 1\nfrozen 0\n")
	h.mkdir(tNS + "/command-inbox")
	return h
}

func (h *fakeHost) WriteControl(p, v string) error {
	h.writes = append(h.writes, p+"="+v)
	if !strings.HasSuffix(p, "/cgroup.freeze") {
		return errors.New("unexpected write")
	}
	if v == "0" && h.thawFail {
		return errors.New("thaw refused")
	}
	h.files[p] = []byte(v + "\n")
	ev := path.Dir(p) + "/cgroup.events"
	h.files[ev] = []byte("populated 1\nfrozen " + v + "\n")
	if v == "1" {
		h.now += h.freezeMS
		if h.onFreeze != nil {
			h.onFreeze()
		}
	}
	return nil
}

func (h *fakeHost) Euid() int                   { return h.euid }
func (h *fakeHost) Identity() (Identity, error) { return h.id, nil }
func (h *fakeHost) Show(u string) (map[string]string, error) {
	m := map[string]string{}
	for k, v := range h.show[u] {
		m[k] = v
	}
	return m, nil
}
func (h *fakeHost) ProcCgroup(pid int) (string, error) {
	c, ok := h.cgroups[pid]
	if !ok {
		return "", errors.New("no such process")
	}
	return c, nil
}
func (h *fakeHost) Kill(pid int, verify func() error) error {
	if h.killErr != nil {
		return h.killErr
	}
	if e := verify(); e != nil {
		return e
	}
	h.killed = append(h.killed, pid)
	if h.killHook != nil {
		h.killHook()
	}
	for u, p := range h.show {
		if p["MainPID"] == strconv.Itoa(pid) && !h.noProof {
			p["ExecMainCode"], p["ExecMainStatus"], p["ActiveState"] = "2", "9", "activating"
			_ = u
		}
	}
	return nil
}
func (h *fakeHost) Now() time.Duration    { return h.now }
func (h *fakeHost) Sleep(d time.Duration) { h.now += d }

func (h *fakeHost) Run(argv ...string) ([]byte, error) {
	h.commands = append(h.commands, argv)
	out, ok := h.netLinks[strings.Join(argv, " ")]
	if !ok {
		return nil, errors.New("no such listing")
	}
	return []byte(out), nil
}
func (h *fakeHost) Metrics() (string, error) {
	if h.metrics == "" {
		return "", errors.New("unavailable")
	}
	return h.metrics, nil
}

const nodeCG = "/sys/fs/cgroup/system.slice/agents-cloud-node.service"

func request(kill, target string) Request {
	q := Request{RunID: tRun, Confirm: tRun, Expect: tID, Kill: kill, Target: target, Operation: tOP, Workspace: tWS, Timeout: time.Minute}
	if target == "node" {
		q.NodeState = tNS
	}
	return q
}
