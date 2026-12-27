package soak

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// nodeFixture builds a fake node root: /run/netns, /proc, /sys.
type nodeFixture struct {
	t    *testing.T
	root string
}

func newNodeFixture(t *testing.T) *nodeFixture {
	t.Helper()
	f := &nodeFixture{t: t, root: t.TempDir()}
	f.file("proc/self/mountinfo", "22 1 0:21 / /proc rw,nosuid - proc proc rw\n25 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n")
	f.netnsLink("1", 4026531840)
	f.netnsLink("2", 4026531840)
	f.dir("sys/class/net/eth0")
	f.dir("sys/fs/cgroup/system.slice/node-agent.service")
	f.dir("sys/block/sda")
	f.dir("sys/block/loop7")
	return f
}

func (f *nodeFixture) dir(p string) {
	f.t.Helper()
	if err := os.MkdirAll(filepath.Join(f.root, p), 0o700); err != nil {
		f.t.Fatal(err)
	}
}

func (f *nodeFixture) file(p, body string) {
	f.t.Helper()
	f.dir(filepath.Dir(p))
	if err := os.WriteFile(filepath.Join(f.root, p), []byte(body), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *nodeFixture) netnsLink(pid string, ino int) {
	f.t.Helper()
	f.dir("proc/" + pid + "/ns")
	if err := os.Symlink(fmt.Sprintf("net:[%d]", ino), filepath.Join(f.root, "proc", pid, "ns", "net")); err != nil {
		f.t.Fatal(err)
	}
}

func (f *nodeFixture) remove(p string) {
	f.t.Helper()
	if err := os.RemoveAll(filepath.Join(f.root, p)); err != nil {
		f.t.Fatal(err)
	}
}

func (f *nodeFixture) collect(node string) Inventory {
	f.t.Helper()
	inv, err := CollectInventory(f.root, node)
	if err != nil {
		f.t.Fatal(err)
	}
	return inv
}

// addVM adds the kernel objects one microVM holds.
func (f *nodeFixture) addVM(n int) {
	f.file(fmt.Sprintf("run/netns/vm%d", n), "")
	f.netnsLink(fmt.Sprint(100+n), 4026532000+n)
	f.file(fmt.Sprintf("sys/class/net/tap%d/tun_flags", n), "0x1002\n")
	f.dir(fmt.Sprintf("sys/fs/cgroup/agents-cloud/vm%d/vmm", n))
	f.file(fmt.Sprintf("sys/block/loop%d/loop/backing_file", n), fmt.Sprintf("/var/lib/shapebox/vm%d/root.ext4\n", n))
	f.file(fmt.Sprintf("sys/block/dm-%d/dm/name", n), fmt.Sprintf("vm%d-root\n", n))
	b, _ := os.ReadFile(filepath.Join(f.root, "proc/self/mountinfo"))
	f.file("proc/self/mountinfo", string(b)+fmt.Sprintf("%d 25 0:4 net:[%d] /run/netns/vm%d rw shared:5 - nsfs nsfs rw\n", 200+n, 4026532000+n, n))
}

func TestCollectInventoryReadsEveryKind(t *testing.T) {
	f := newNodeFixture(t)
	f.addVM(1)
	// Non-numeric /proc entries are not processes, even with a net link.
	f.dir("proc/self/ns")
	os.Symlink("net:[4026539999]", filepath.Join(f.root, "proc/self/ns/net"))
	inv := f.collect("lab02")
	want := map[ObjectKind][]string{
		KindNetns:  {"inode:4026531840", "inode:4026532001", "name:vm1"},
		KindTap:    {"tap1"},
		KindCgroup: {"agents-cloud", "agents-cloud/vm1", "agents-cloud/vm1/vmm", "system.slice", "system.slice/node-agent.service"},
		KindLoop:   {"loop1=/var/lib/shapebox/vm1/root.ext4"},
		KindDM:     {"dm-1=vm1-root"},
		KindMount:  {"/ ext4 /dev/sda1", "/proc proc proc", "/run/netns/vm1 nsfs nsfs"},
	}
	if !reflect.DeepEqual(inv.Objects, want) {
		t.Fatalf("objects\n got %v\nwant %v", inv.Objects, want)
	}
	if inv.Version != InventoryVersion || inv.Node != "lab02" || time.Since(inv.Taken) > time.Minute {
		t.Fatalf("header %+v", inv)
	}
	// An empty root (no /run/netns, /sys or mountinfo) is an empty inventory.
	empty, err := CollectInventory(t.TempDir(), "n")
	if err != nil || validInventory(empty) != nil {
		t.Fatalf("empty root: %v", err)
	}
	for _, k := range ObjectKinds {
		if v, ok := empty.Objects[k]; !ok || len(v) != 0 {
			t.Fatalf("empty root %s: %v", k, v)
		}
	}
	for _, bad := range []string{"", "a/b", "../x", strings.Repeat("n", 65)} {
		if _, err := CollectInventory(f.root, bad); err == nil {
			t.Fatalf("accepted node %q", bad)
		}
	}
	f.file("proc/self/mountinfo", "25 1 8:1 / / rw\n")
	if _, err := CollectInventory(f.root, "lab02"); err == nil || !strings.Contains(err.Error(), "mount") {
		t.Fatalf("malformed mountinfo accepted: %v", err)
	}
}

func TestInventoryMountPathWhitespace(t *testing.T) {
	f := newNodeFixture(t)
	base := f.collect("lab02")
	raw := readFile(t, filepath.Join(f.root, "proc/self/mountinfo"))
	f.file("proc/self/mountinfo", raw+"300 25 8:1 /other\u00a0/run/user/0 /work\u2003dir rw - ext4 /dev/vol\u00a0name rw\n")
	diff := CompareInventories(base, f.collect("lab02"))
	if diff.Status != InventoryLeaked || !reflect.DeepEqual(diff.Leaked[KindMount], []string{"/work\u2003dir ext4 /dev/vol\u00a0name"}) {
		t.Fatalf("missing mount: %+v", diff)
	}
}

func TestCompareInventoriesTyped(t *testing.T) {
	f := newNodeFixture(t)
	f.addVM(1)
	base := f.collect("lab02")
	time.Sleep(2 * time.Millisecond)
	// Clean: the soak's VM 2 came and went, VM 1 (pre-existing) stays.
	f.addVM(2)
	f.remove("run/netns/vm2")
	f.remove("sys/class/net/tap2")
	f.remove("sys/fs/cgroup/agents-cloud/vm2")
	f.remove("sys/block/loop2")
	f.remove("sys/block/dm-2")
	f.remove("proc/102")
	f.file("proc/self/mountinfo", strings.ReplaceAll(readFile(t, filepath.Join(f.root, "proc/self/mountinfo")), "202 25 0:4 net:[4026532002] /run/netns/vm2 rw shared:5 - nsfs nsfs rw\n", ""))
	// The operator's login session and runtime dir churn and are ignored.
	f.dir("sys/fs/cgroup/user.slice/user-0.slice/session-9.scope")
	b, _ := os.ReadFile(filepath.Join(f.root, "proc/self/mountinfo"))
	f.file("proc/self/mountinfo", string(b)+"300 25 0:50 / /run/user/0 rw - tmpfs tmpfs rw\n")
	clean := f.collect("lab02")
	d := CompareInventories(base, clean)
	if d.Status != InventoryPass || len(d.Leaked) != 0 || len(d.Released) != 0 || d.Detail != "" {
		t.Fatalf("clean diff %+v", d)
	}
	if d.Baseline[KindCgroup] != 5 || d.Final[KindCgroup] != 5 || d.Final[KindMount] != 3 {
		t.Fatalf("counts %+v %+v", d.Baseline, d.Final)
	}
	// Leaked: VM 3 left every object behind; VM 1's tap was released.
	f.addVM(3)
	f.remove("sys/class/net/tap1")
	leaked := f.collect("lab02")
	d = CompareInventories(base, leaked)
	if d.Status != InventoryLeaked {
		t.Fatalf("leak not found: %+v", d)
	}
	want := map[ObjectKind][]string{
		KindNetns:  {"inode:4026532003", "name:vm3"},
		KindTap:    {"tap3"},
		KindCgroup: {"agents-cloud/vm3", "agents-cloud/vm3/vmm"},
		KindLoop:   {"loop3=/var/lib/shapebox/vm3/root.ext4"},
		KindDM:     {"dm-3=vm3-root"},
		KindMount:  {"/run/netns/vm3 nsfs nsfs"},
	}
	if !reflect.DeepEqual(d.Leaked, want) || !reflect.DeepEqual(d.Released, map[ObjectKind][]string{KindTap: {"tap1"}}) {
		t.Fatalf("leaked %v released %v", d.Leaked, d.Released)
	}
	if d.Detail != "objects only in the final inventory: netns=2 tap=1 cgroup=2 loop=1 dm=1 mount=1" {
		t.Fatalf("detail %q", d.Detail)
	}
	// Only a release: pass.
	f2 := newNodeFixture(t)
	f2.addVM(1)
	b1 := f2.collect("n")
	time.Sleep(2 * time.Millisecond)
	f2.remove("sys/class/net/tap1")
	if d := CompareInventories(b1, f2.collect("n")); d.Status != InventoryPass || len(d.Released[KindTap]) != 1 {
		t.Fatalf("release only: %+v", d)
	}
	// A loop device rebound to another file is a different object.
	f2.file("sys/block/loop1/loop/backing_file", "/other\n")
	if d := CompareInventories(b1, f2.collect("n")); d.Status != InventoryLeaked || d.Leaked[KindLoop][0] != "loop1=/other" {
		t.Fatalf("rebound loop: %+v", d)
	}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestCompareInventoriesIncomplete(t *testing.T) {
	now := time.Now().UTC()
	good := func(node string, at time.Time) Inventory {
		o := map[ObjectKind][]string{}
		for _, k := range ObjectKinds {
			o[k] = []string{}
		}
		return Inventory{Version: InventoryVersion, Node: node, Taken: at, Objects: o}
	}
	if d := CompareInventories(good("n", now), good("n", now.Add(time.Second))); d.Status != InventoryPass {
		t.Fatalf("%+v", d)
	}
	cases := map[string]func(b, f *Inventory){
		"different nodes":     func(b, f *Inventory) { f.Node = "m" },
		"final not later":     func(b, f *Inventory) { f.Taken = b.Taken },
		"final earlier":       func(b, f *Inventory) { f.Taken = b.Taken.Add(-time.Second) },
		"baseline version":    func(b, f *Inventory) { b.Version = 2 },
		"final version":       func(b, f *Inventory) { f.Version = 0 },
		"missing kind":        func(b, f *Inventory) { delete(f.Objects, KindTap) },
		"unknown kind":        func(b, f *Inventory) { b.Objects["socket"] = nil },
		"zero time":           func(b, f *Inventory) { b.Taken = time.Time{} },
		"invalid node":        func(b, f *Inventory) { b.Node, f.Node = "a/b", "a/b" },
		"baseline node empty": func(b, f *Inventory) { b.Node = "" },
	}
	for name, mutate := range cases {
		b, f := good("n", now), good("n", now.Add(time.Second))
		mutate(&b, &f)
		d := CompareInventories(b, f)
		if d.Status != InventoryIncomplete || d.Detail == "" || d.Leaked != nil {
			t.Fatalf("%s: %+v", name, d)
		}
	}
}

func writeInv(t *testing.T, dir, name string, inv Inventory) {
	t.Helper()
	os.MkdirAll(filepath.Join(dir, InventoryDir), 0o700)
	if err := WriteInventory(filepath.Join(dir, InventoryDir, name), inv); err != nil {
		t.Fatal(err)
	}
}

// recordRun writes a minimal clean run directory.
func recordRun(t *testing.T, dir string) {
	t.Helper()
	rec, err := OpenRecorder(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for i, phase := range []string{PhaseBaseline, PhaseSteady, PhaseFinal} {
		rec.Sample(Sample{Time: now.Add(time.Duration(i) * time.Minute), Target: "cp", Phase: phase, OK: true, Values: withProcessGauges(map[string]float64{"shapebox_capacity_reserved_machines": 0})})
	}
	rec.Event(Event{Time: now.Add(time.Minute), Phase: PhaseSteady, Action: "create", Machine: "m00001", Outcome: "success", Seconds: 1})
	rec.Event(Event{Time: now.Add(2 * time.Minute), Phase: PhaseDrain, Action: "drain_delete", Machine: "m00001", Outcome: "success"})
	rec.Close()
	info, _ := json.Marshal(RunInfo{RunID: "r1", Started: now, SteadyStart: now.Add(time.Minute), DrainStart: now.Add(2 * time.Minute), Finished: now.Add(2 * time.Minute), Duration: Duration{Duration: time.Minute}, Targets: []string{"cp"}, Tolerances: Tolerances{OpenFDs: 1, ActionFailure: 0.01, ScrapeFailure: 0.01}})
	os.WriteFile(filepath.Join(dir, RunFile), info, 0o600)
}

func TestReportJudgesNodeInventories(t *testing.T) {
	dir := t.TempDir()
	recordRun(t, dir)
	rep, err := BuildReport(dir)
	if c := check(rep, "kernel_objects"); err != nil || !rep.Pass || c == nil || c.Status != "skipped" || rep.Kernel != nil {
		t.Fatalf("no inventories: %+v %v", c, err)
	}
	f := newNodeFixture(t)
	base := f.collect("lab02")
	base.Taken = base.Taken.Add(-time.Minute)
	finalCapture := func() Inventory {
		inv := f.collect("lab02")
		inv.Taken = inv.Taken.Add(3 * time.Minute)
		return inv
	}
	writeInv(t, dir, "lab02"+InventoryBaseline, base)
	// Baseline only: incomplete, fail.
	rep, _ = BuildReport(dir)
	if c := check(rep, "kernel_objects"); rep.Pass || c.Status != "fail" || c.Target != "lab02" || !strings.Contains(c.Detail, "final inventory missing") {
		t.Fatalf("baseline only: %+v", c)
	}
	writeInv(t, dir, "lab02"+InventoryFinal, finalCapture())
	rep, err = BuildReport(dir)
	if c := check(rep, "kernel_objects"); err != nil || !rep.Pass || c.Status != "pass" || c.Detail != "pass" || c.Baseline != 5 || c.Final != 5 || len(rep.Kernel) != 1 {
		t.Fatalf("clean inventories: %+v %v\n%s", c, err, Markdown(rep))
	}
	f.addVM(7)
	time.Sleep(2 * time.Millisecond)
	writeInv(t, dir, "lab02"+InventoryFinal, finalCapture())
	// A second node whose final inventory is missing.
	writeInv(t, dir, "lab03"+InventoryBaseline, newNodeFixture(t).collect("lab03"))
	rep, _ = BuildReport(dir)
	var cs []Check
	for _, c := range rep.Checks {
		if c.Name == "kernel_objects" {
			cs = append(cs, c)
		}
	}
	if rep.Pass || len(cs) != 2 || cs[0].Target != "lab02" || cs[0].Status != "fail" || !strings.HasPrefix(cs[0].Detail, "leaked: objects only in the final inventory") || cs[1].Target != "lab03" || cs[1].Status != "fail" {
		t.Fatalf("leaked: %+v", cs)
	}
	if rep.Kernel[0].Status != InventoryLeaked || len(rep.Kernel[0].Leaked[KindTap]) != 1 || rep.Kernel[1].Status != InventoryIncomplete {
		t.Fatalf("typed result %+v", rep.Kernel)
	}
	md := Markdown(rep)
	if !strings.Contains(md, "| lab02 | leaked | tap | 0 | 1 | 1 | 0 |") || !strings.Contains(md, "| lab03 | incomplete |") || strings.Contains(md, "tap7") || strings.Contains(md, "vm7") {
		t.Fatalf("markdown must carry counts, not object names:\n%s", md)
	}
	// Report regeneration from the recorded files is stable.
	again, err := BuildReport(dir)
	if err != nil || !reflect.DeepEqual(again.Kernel, rep.Kernel) {
		t.Fatalf("not reproducible: %v", err)
	}
	// A file naming another node, or with unknown fields, is incomplete.
	other := f.collect("lab09")
	writeInv(t, dir, "lab03"+InventoryFinal, other)
	rep, _ = BuildReport(dir)
	if rep.Kernel[1].Status != InventoryIncomplete || !strings.Contains(rep.Kernel[1].Detail, `names node "lab09"`) {
		t.Fatalf("foreign node: %+v", rep.Kernel[1])
	}
	os.WriteFile(filepath.Join(dir, InventoryDir, "lab03"+InventoryFinal), []byte(`{"version":1,"node":"lab03","taken":"2030-01-01T00:00:00Z","objects":{},"extra":1}`), 0o600)
	rep, _ = BuildReport(dir)
	if rep.Kernel[1].Status != InventoryIncomplete || !strings.Contains(rep.Kernel[1].Detail, "invalid inventory") {
		t.Fatalf("unknown field: %+v", rep.Kernel[1])
	}
	// Unrelated files are ignored; an invalid node file name is an error.
	os.WriteFile(filepath.Join(dir, InventoryDir, "README"), nil, 0o600)
	if _, err := BuildReport(dir); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, InventoryDir, "a b"+InventoryFinal), nil, 0o600)
	if _, err := BuildReport(dir); err == nil {
		t.Fatal("invalid inventory file name accepted")
	}
}
