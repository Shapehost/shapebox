package createkill

import (
	"errors"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestReadRecordStates(t *testing.T) {
	f := newFS()
	f.put("/a/empty", "")
	f.put("/a/partial", `{"id":"x"`)
	f.put("/a/two", `{} {}`)
	f.put("/a/array", `[1]`)
	f.put("/a/ok", `{"id":"x"}`)
	f.mkdir("/a/dir")
	f.put("/a/link", "x")
	f.hostile["/a/link"] = true
	for p, want := range map[string]State{"/a/none": Absent, "/a/empty": Empty, "/a/partial": Partial, "/a/two": Partial,
		"/a/array": Partial, "/a/ok": Complete, "/a/dir": Hostile, "/a/link": Hostile, "": Absent} {
		if got := ReadRecord(f, p).State; got != want {
			t.Errorf("%q: %s, want %s", p, got, want)
		}
	}
}

func TestReachedEveryStep(t *testing.T) {
	for _, s := range []int{0, 3, 4, 5, 6, 7, 8, 9, 10, 12} {
		for _, restricted := range []bool{false, true} {
			f := newFS()
			step(f, s, restricted)
			n := names("")
			if s >= 3 {
				n = names(tOWN)
			}
			if got := Observe(f, n).Reached(); got != s {
				t.Errorf("step %d restricted %v: reached %d", s, restricted, got)
			}
		}
	}
}

func TestWindowDetection(t *testing.T) {
	n := names(tOWN)
	cases := []struct {
		name string
		set  func(f *fakeFS)
		want string
	}{
		{"complete step 6", func(f *fakeFS) { step(f, 6, false) }, ""},
		{"complete step 9", func(f *fakeFS) { step(f, 9, true) }, ""},
		{"empty route", func(f *fakeFS) { f.put(n.Route, "") }, "W2"},
		{"empty intent", func(f *fakeFS) { step(f, 5, false); f.put(n.Intent, "") }, "W2"},
		{"partial intent", func(f *fakeFS) { step(f, 5, false); f.put(n.Intent, `{"id"`) }, "W2"},
		{"empty started", func(f *fakeFS) { step(f, 10, false); f.put(n.Started, "") }, "W2"},
		{"empty prepared", func(f *fakeFS) { step(f, 8, false); f.put(n.Prepared, "") }, "W2"},
		{"empty claim", func(f *fakeFS) { step(f, 7, true); f.put(n.Claims[".intent.json"], "") }, "W2"},
		{"netns before prepared", func(f *fakeFS) { step(f, 8, false) }, "W1"},
		{"cgroup only", func(f *fakeFS) { step(f, 7, false); f.mkdir(n.Cgroup) }, "W1"},
		{"veth only", func(f *fakeFS) { step(f, 7, true); f.put(n.HostVeth, "") }, "W1"},
		{"claim only", func(f *fakeFS) { step(f, 7, true); f.put(n.Claims[".intent.json"], "{}") }, "W1"},
		{"hostile netns", func(f *fakeFS) { step(f, 7, false); f.hostile[n.Netns] = true }, "hostile"},
		{"hostile intent", func(f *fakeFS) { step(f, 6, false); f.hostile[n.Intent] = true }, "hostile"},
	}
	for _, c := range cases {
		f := newFS()
		c.set(f)
		if got := Observe(f, n).Window(); got != c.want {
			t.Errorf("%s: window %q, want %q", c.name, got, c.want)
		}
	}
}

func TestNamesRefuseHostileIDs(t *testing.T) {
	for _, op := range []string{"", "..", "../" + tOP[3:], strings.ToUpper(tOP), tOP + "0", tOP[:31] + "/"} {
		if _, e := NewNames(tWS, op, ""); e == nil {
			t.Errorf("operation %q accepted", op)
		}
	}
	for _, ws := range []string{"", "rel", "/", "/a/../b", "/a/"} {
		if _, e := NewNames(ws, tOP, ""); e == nil {
			t.Errorf("workspace %q accepted", ws)
		}
	}
	if _, e := NewNames(tWS, tOP, "../x"); e == nil {
		t.Error("owner accepted")
	}
	if _, _, e := InboxNames(tNS, "../"+tCMD[3:]); e == nil {
		t.Error("command accepted")
	}
	n := names(tOWN)
	if n.VethName != "acpo0123456789" || n.Table != "acpn_0123456789ab" || n.NetnsName != "ac-persistent-"+tOP || n.Cgroup != tCG+"/persistent/"+tOP {
		t.Errorf("names %+v", n)
	}
}

func frozenAtEnd(t *testing.T, h *fakeHost) {
	t.Helper()
	if got := string(h.files[tCG+"/supervisor/cgroup.freeze"]); got != "0\n" {
		t.Fatalf("supervisor left frozen: %q (writes %v)", got, h.writes)
	}
}

func TestTriggerKillsAtCompleteIntent(t *testing.T) {
	h := newHost()
	step(h.fakeFS, 6, false)
	r, e := Trigger(h, request("K5", "helper"))
	if e != nil || r.Decision != Killed || len(h.killed) != 1 || h.killed[0] != 100 {
		t.Fatalf("decision %q err %v killed %v errors %v", r.Decision, e, h.killed, r.Errors)
	}
	if !r.Froze || !r.KillProved || r.StepReached != 6 || r.Owner != tOWN || r.FreezeAfter != "0" {
		t.Fatalf("receipt %+v", r)
	}
	if len(h.writes) != 2 || !strings.HasSuffix(h.writes[0], "=1") || !strings.HasSuffix(h.writes[1], "=0") {
		t.Fatalf("writes %v", h.writes)
	}
	frozenAtEnd(t, h)
}

func TestTriggerEveryHelperRowKillsOnlyAtItsStep(t *testing.T) {
	at := map[string]int{"K2": 3, "K3": 4, "K4": 5, "K5": 6, "K6": 7, "K7": 9, "K8": 10, "K9": 10, "K10": 12}
	for kill, s := range at {
		h := newHost()
		step(h.fakeFS, s, true)
		r, e := Trigger(h, request(kill, "helper"))
		if e != nil || r.Decision != Killed {
			t.Errorf("%s at %d: %q %v %v", kill, s, r.Decision, e, r.Errors)
		}
		frozenAtEnd(t, h)
	}
}

func TestTriggerThawsWithoutKillWhenRecordEmptyWhileFrozen(t *testing.T) {
	h := newHost()
	step(h.fakeFS, 6, false)
	n := names(tOWN)
	// The marker was complete, but a retry's writeExclusive is caught empty
	// under the freeze: never kill in W2.
	h.onFreeze = func() { h.put(n.Started, "") }
	r, e := Trigger(h, request("K5", "helper"))
	if e != nil || r.Decision != "missed:W2" || len(h.killed) != 0 {
		t.Fatalf("decision %q err %v killed %v", r.Decision, e, h.killed)
	}
	frozenAtEnd(t, h)
}

func TestTriggerNeverKillsInNetnsWindow(t *testing.T) {
	h := newHost()
	step(h.fakeFS, 7, true)
	n := names(tOWN)
	h.onFreeze = func() { h.put(n.Netns, "ns") }
	r, e := Trigger(h, request("K6", "helper"))
	if e != nil || r.Decision != "missed:W1" || len(h.killed) != 0 {
		t.Fatalf("decision %q err %v killed %v", r.Decision, e, h.killed)
	}
	frozenAtEnd(t, h)
}

func TestTriggerWaitsForMarkerAndReportsPassedAndTimeout(t *testing.T) {
	h := newHost()
	step(h.fakeFS, 9, false)
	r, e := Trigger(h, request("K5", "helper"))
	if e != nil || r.Decision != "missed:passed" || r.Froze || len(h.killed) != 0 {
		t.Fatalf("passed: %q %v froze %v", r.Decision, e, r.Froze)
	}
	h = newHost()
	step(h.fakeFS, 5, false)
	r, e = Trigger(h, request("K5", "helper"))
	if e != nil || r.Decision != "missed:timeout" || r.Froze || len(h.killed) != 0 {
		t.Fatalf("timeout: %q %v", r.Decision, e)
	}
	// An empty intent is never a K5 marker... it is W2 once frozen.
	h = newHost()
	step(h.fakeFS, 5, false)
	h.put(names(tOWN).Intent, "")
	r, _ = Trigger(h, request("K5", "helper"))
	if r.Decision != "missed:W2" || len(h.killed) != 0 {
		t.Fatalf("empty intent: %q", r.Decision)
	}
	frozenAtEnd(t, h)
}

func TestTriggerRowConditions(t *testing.T) {
	h := newHost()
	step(h.fakeFS, 5, false)
	h.put(names(tOWN).JournalDir+"/other.intent.json", "{}")
	if r, _ := Trigger(h, request("K4", "helper")); r.Decision == Killed {
		t.Fatal("K4 killed with a non-empty journal directory")
	}
	h = newHost()
	step(h.fakeFS, 6, false)
	h.mkdir(names(tOWN).DisksDir)
	if r, _ := Trigger(h, request("K6", "helper")); r.Decision == Killed {
		t.Fatal("K6 killed with an empty disks directory")
	}
}

func TestTriggerFreezeNotConfirmedIsAMiss(t *testing.T) {
	h := newHost()
	step(h.fakeFS, 6, false)
	h.onFreeze = func() { h.put(tCG+"/supervisor/cgroup.events", "populated 1\nfrozen 0\n") }
	r, _ := Trigger(h, request("K5", "helper"))
	if r.Decision != "missed:freeze" || len(h.killed) != 0 {
		t.Fatalf("decision %q", r.Decision)
	}
	frozenAtEnd(t, h)
}

func TestTriggerSlowFreezeIsAMiss(t *testing.T) {
	h := newHost()
	step(h.fakeFS, 6, false)
	h.freezeMS = 4500 * time.Millisecond
	r, _ := Trigger(h, request("K5", "helper"))
	if r.Decision != "missed:deadline" || len(h.killed) != 0 {
		t.Fatalf("decision %q", r.Decision)
	}
	frozenAtEnd(t, h)
}

func TestTriggerPIDChangedIsAMiss(t *testing.T) {
	h := newHost()
	step(h.fakeFS, 6, false)
	h.onFreeze = func() { h.show[HelperUnit]["MainPID"] = "300" }
	r, _ := Trigger(h, request("K5", "helper"))
	if r.Decision != "missed:pid" || len(h.killed) != 0 {
		t.Fatalf("decision %q", r.Decision)
	}
	frozenAtEnd(t, h)
}

func TestTriggerNoSystemdProofIsAnError(t *testing.T) {
	h := newHost()
	step(h.fakeFS, 6, false)
	h.noProof = true
	r, e := Trigger(h, request("K5", "helper"))
	if e == nil || r.KillProved || r.Decision != Killed {
		t.Fatalf("decision %q err %v", r.Decision, e)
	}
	frozenAtEnd(t, h)
}

func nodeFrozenAtEnd(t *testing.T, h *fakeHost) {
	t.Helper()
	if got := string(h.files[nodeCG+"/cgroup.freeze"]); got != "0\n" {
		t.Fatalf("node left frozen: %q (writes %v)", got, h.writes)
	}
}

func TestTriggerNodeRowsFreezeTheNodeNotTheHelper(t *testing.T) {
	h := newHost()
	step(h.fakeFS, 12, true)
	r, e := Trigger(h, request("K12", "node"))
	if e != nil || r.Decision != Killed || !r.Froze || h.killed[0] != 200 {
		t.Fatalf("decision %q err %v writes %v killed %v", r.Decision, e, h.writes, h.killed)
	}
	if len(h.writes) != 2 || h.writes[0] != nodeCG+"/cgroup.freeze=1" || h.writes[1] != nodeCG+"/cgroup.freeze=0" {
		t.Fatalf("writes %v", h.writes)
	}
	frozenAtEnd(t, h)
	nodeFrozenAtEnd(t, h)
	h = newHost()
	step(h.fakeFS, 7, true)
	r, e = Trigger(h, request("K11", "node"))
	if e != nil || r.Decision != Killed {
		t.Fatalf("K11: %q %v", r.Decision, e)
	}
	h = newHost()
	cmd, receipt, _ := InboxNames(tNS, tCMD)
	h.put(cmd, `{"id":"`+tCMD+`"}`)
	q := request("K1", "node")
	q.Command = tCMD
	if r, e = Trigger(h, q); e != nil || r.Decision != Killed || r.StepReached != 1 {
		t.Fatalf("K1: %q %v", r.Decision, e)
	}
	h = newHost()
	h.put(cmd, `{"id":"`+tCMD+`"}`)
	h.put(receipt, `{}`)
	if r, _ = Trigger(h, q); r.Decision != "missed:passed" || len(h.killed) != 0 {
		t.Fatalf("K1 acked: %q", r.Decision)
	}
}

// An empty inbox file (writeCommandImmutable between create and write) makes
// the restarted agent refuse every command: never kill the node then.
func TestTriggerNodeNeverKillsWithAnIncompleteInboxFile(t *testing.T) {
	for _, body := range []string{"", `{"id"`} {
		h := newHost()
		step(h.fakeFS, 12, true)
		other := tNS + "/command-inbox/" + tOWN + ".receipt.json"
		h.onFreeze = func() { h.put(other, body) }
		r, e := Trigger(h, request("K12", "node"))
		if e != nil || r.Decision != "missed:inbox" || len(h.killed) != 0 || len(r.InboxEmpty) != 1 {
			t.Fatalf("%q: decision %q err %v killed %v", body, r.Decision, e, h.killed)
		}
		nodeFrozenAtEnd(t, h)
	}
	h := newHost()
	cmd, _, _ := InboxNames(tNS, tCMD)
	h.put(cmd, `{"id":"`+tCMD+`"}`)
	h.onFreeze = func() { h.put(tNS+"/command-inbox/"+tOWN+".command.json", "") }
	q := request("K1", "node")
	q.Command = tCMD
	if r, _ := Trigger(h, q); r.Decision != "missed:inbox" || len(h.killed) != 0 {
		t.Fatalf("K1: %q", r.Decision)
	}
}

// K3 and K4 markers are empty directories: no listing is required.
func TestTriggerDirectoryMarkersAreEmptyDirectories(t *testing.T) {
	for kill, s := range map[string]int{"K3": 4, "K4": 5} {
		h := newHost()
		step(h.fakeFS, s, false)
		n := names(tOWN)
		if l, _ := h.List(n.OwnerDir); s == 4 && len(l) != 0 {
			t.Fatalf("owner dir not empty: %v", l)
		}
		r, e := Trigger(h, request(kill, "helper"))
		if e != nil || r.Decision != Killed || r.StepReached != s {
			t.Errorf("%s: %q %v step %d", kill, r.Decision, e, r.StepReached)
		}
	}
}

// Any process in the supervisor besides the helper, such as an in-flight
// `ip netns add` that would outlive the kill (LNX-18 race), is a miss.
func TestTriggerAnyOtherSupervisorProcessIsAMiss(t *testing.T) {
	for _, procs := range []string{"100\n101\n", "101\n", "", "100\nx\n"} {
		h := newHost()
		step(h.fakeFS, 9, true)
		h.onFreeze = func() { h.put(tCG+"/supervisor/cgroup.procs", procs) }
		r, _ := Trigger(h, request("K7", "helper"))
		if r.Decision != "missed:child" || len(h.killed) != 0 {
			t.Errorf("procs %q: decision %q", procs, r.Decision)
		}
		frozenAtEnd(t, h)
	}
}

func TestTriggerRefusals(t *testing.T) {
	cases := map[string]func(h *fakeHost, q *Request){
		"lab_confirm":                   func(_ *fakeHost, q *Request) { q.Confirm = "other-run-1" },
		"lab_confirm empty":             func(_ *fakeHost, q *Request) { q.Confirm, q.RunID = "", "" },
		"unknown_kill":                  func(_ *fakeHost, q *Request) { q.Kill = "K13" },
		"step 8 is not a kill":          func(_ *fakeHost, q *Request) { q.Kill = "K8.5" },
		"target_differs_from_row":       func(_ *fakeHost, q *Request) { q.Target = "node" },
		"operation":                     func(_ *fakeHost, q *Request) { q.Operation = "../x" },
		"command_only_for_inbox_row":    func(_ *fakeHost, q *Request) { q.Command = tCMD },
		"timeout":                       func(_ *fakeHost, q *Request) { q.Timeout = 0 },
		"not_root":                      func(h *fakeHost, _ *Request) { h.euid = 1000 },
		"install_identity":              func(h *fakeHost, _ *Request) { h.id.BootID = "b2" },
		"install_identity empty":        func(h *fakeHost, q *Request) { h.id, q.Expect = Identity{}, Identity{} },
		"names":                         func(_ *fakeHost, q *Request) { q.Workspace = "rel" },
		"unit_not_running":              func(h *fakeHost, _ *Request) { h.show[HelperUnit]["ActiveState"] = "activating" },
		"unit_pacing":                   func(h *fakeHost, _ *Request) { h.show[HelperUnit]["ActiveEnterTimestampMonotonic"] = "990000000" },
		"cgroup_not_thawed":             func(h *fakeHost, _ *Request) { h.put(tCG+"/supervisor/cgroup.freeze", "1\n") },
		"node_state_only_for_node_rows": func(_ *fakeHost, q *Request) { q.NodeState = tNS },
		"main_pid_cgroup":               func(h *fakeHost, _ *Request) { h.cgroups[100] = "/system.slice/other.service" },
	}
	for name, mutate := range cases {
		h := newHost()
		step(h.fakeFS, 6, false)
		q := request("K5", "helper")
		mutate(h, &q)
		r, e := Trigger(h, q)
		if !errors.Is(e, ErrRefused) || !strings.HasPrefix(r.Decision, "refused:") || len(h.killed) != 0 || len(h.writes) != 0 {
			t.Errorf("%s: decision %q err %v killed %v writes %v", name, r.Decision, e, h.killed, h.writes)
		}
		if want := strings.Fields(name)[0]; !strings.HasSuffix(r.Decision, want) && name != "step 8 is not a kill" {
			t.Errorf("%s: decision %q", name, r.Decision)
		}
	}
}

func TestTriggerSignalsAtMostOnce(t *testing.T) {
	h := newHost()
	step(h.fakeFS, 6, false)
	if _, e := Trigger(h, request("K5", "helper")); e != nil {
		t.Fatal(e)
	}
	// The first kill moved the unit out of active: a second invocation in the
	// same run refuses on pacing and state, never signals again.
	r, e := Trigger(h, request("K5", "helper"))
	if !errors.Is(e, ErrRefused) || len(h.killed) != 1 {
		t.Fatalf("second: %q %v killed %v", r.Decision, e, h.killed)
	}
}

// A panic between the freeze and the decision still thaws (the thaw is
// deferred before the freeze write).
func TestTriggerThawsOnPanic(t *testing.T) {
	h := newHost()
	step(h.fakeFS, 6, false)
	h.onFreeze = func() { panic("boom") }
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("no panic")
			}
		}()
		_, _ = Trigger(h, request("K5", "helper"))
	}()
	if len(h.killed) != 0 {
		t.Fatalf("killed %v", h.killed)
	}
	frozenAtEnd(t, h)
}

// A miss whose thaw fails leaves the cgroup frozen: that is an error, not a
// quiet miss.
func TestTriggerMissWithFailedThawIsAnError(t *testing.T) {
	h := newHost()
	step(h.fakeFS, 9, false)
	h.thawFail = true
	h.onFreeze = func() { h.put(tCG+"/supervisor/cgroup.procs", "100\n101\n") }
	r, e := Trigger(h, request("K7", "helper"))
	if e == nil || r.Decision != "missed:child" || r.FreezeAfter != "1" || len(h.killed) != 0 {
		t.Fatalf("decision %q err %v freeze_after %q", r.Decision, e, r.FreezeAfter)
	}
}

// A termination signal while frozen cancels the kill, thaws, and fails.
func TestTriggerSignalWhileFrozenCancelsTheKill(t *testing.T) {
	h := newHost()
	step(h.fakeFS, 6, false)
	h.onFreeze = func() {
		_ = syscall.Kill(os.Getpid(), syscall.SIGHUP)
		time.Sleep(100 * time.Millisecond)
	}
	r, e := Trigger(h, request("K5", "helper"))
	if e == nil || r.Decision != "missed:signal" || len(h.killed) != 0 {
		t.Fatalf("decision %q err %v killed %v", r.Decision, e, h.killed)
	}
	frozenAtEnd(t, h)
}

// After the kill systemd may remove the unit cgroup: a gone cgroup is thawed.
func TestTriggerGoneCgroupAfterKillIsThawed(t *testing.T) {
	h := newHost()
	step(h.fakeFS, 12, true)
	h.thawFail = true
	r, e := Trigger(h, request("K12", "node"))
	// thaw failed and the file still reads 1: not gone, so an error.
	if e == nil || r.FreezeAfter != "1" {
		t.Fatalf("decision %q err %v freeze_after %q", r.Decision, e, r.FreezeAfter)
	}
	h2 := newHost()
	step(h2.fakeFS, 12, true)
	h2.thawFail = true
	h2.killHook = func() {
		delete(h2.files, nodeCG+"/cgroup.freeze")
		delete(h2.files, nodeCG+"/cgroup.events")
		delete(h2.dirs, nodeCG)
	}
	r, e = Trigger(h2, request("K12", "node"))
	if e != nil || r.Decision != Killed || r.FreezeAfter != "gone" || len(r.Errors) != 0 {
		t.Fatalf("decision %q err %v freeze_after %q errors %v", r.Decision, e, r.FreezeAfter, r.Errors)
	}
}

// K1: the command was acked between the marker and the freeze. The receipt
// is complete under the freeze, so the row has passed: no kill.
func TestTriggerK1ReceiptWrittenBeforeFreezeIsPassed(t *testing.T) {
	h := newHost()
	cmd, receipt, _ := InboxNames(tNS, tCMD)
	h.put(cmd, `{"id":"`+tCMD+`"}`)
	h.onFreeze = func() { h.put(receipt, `{"id":"`+tCMD+`"}`) }
	q := request("K1", "node")
	q.Command = tCMD
	r, e := Trigger(h, q)
	if e != nil || r.Decision != "missed:passed" || len(h.killed) != 0 {
		t.Fatalf("decision %q err %v killed %v", r.Decision, e, h.killed)
	}
	nodeFrozenAtEnd(t, h)
}

// The marker was a partial route; under the freeze the route is complete but
// does not bind the operation. The frozen observation failed: no kill, and
// the decision names it rather than judging stale records.
func TestTriggerFrozenObservationFailureIsAMiss(t *testing.T) {
	h := newHost()
	n := names(tOWN)
	h.put(n.Route, `{"owner":"`+tOWN+`"`)
	h.onFreeze = func() { h.put(n.Route, `{"owner":"`+tOWN+`","operation_id":"`+tCMD+`"}`) }
	r, e := Trigger(h, request("K2", "helper"))
	if e != nil || r.Decision != "missed:route_owner" || len(h.killed) != 0 {
		t.Fatalf("decision %q err %v killed %v", r.Decision, e, h.killed)
	}
	frozenAtEnd(t, h)
}
