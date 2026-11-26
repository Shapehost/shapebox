package hostruntime

import (
	"errors"
	"fmt"
	"testing"
)

const kernelMemoryEvents = "low 0\nhigh 0\nmax 4\noom %d\noom_kill %d\noom_group_kill 0\n"

func TestParseMemoryEvents(t *testing.T) {
	ev, ok := parseMemoryEvents(fmt.Sprintf(kernelMemoryEvents, 2, 1))
	if !ok || ev != (memoryEvents{OOM: 2, OOMKill: 1}) {
		t.Fatal("kernel memory.events refused", ev, ok)
	}
	if ev, ok = parseMemoryEvents("oom 0\noom_kill 3\noom_group_kill 3\n"); !ok || ev.OOMGroupKill != 3 || ev.OOMKill != 3 {
		t.Fatal("group kill not read", ev, ok)
	}
	for _, raw := range []string{
		"", "oom 0\noom_kill 0", "oom 0\n", "oom_kill 0\n", "oom 0\noom 1\noom_kill 0\n", "oom 01\noom_kill 0\n",
		"oom -1\noom_kill 0\n", "oom 0 0\noom_kill 0\n", "oom  0\noom_kill 0\n", " oom 0\noom_kill 0\n", "oom 0\n\noom_kill 0\n",
		"oom 18446744073709551616\noom_kill 0\n",
	} {
		if _, ok := parseMemoryEvents(raw); ok {
			t.Fatalf("malformed memory.events %q accepted", raw)
		}
	}
	long := ""
	for len(long) <= 4096 {
		long += "max 0\n"
	}
	if _, ok := parseMemoryEvents("oom 0\noom_kill 0\n" + long); ok {
		t.Fatal("unbounded memory.events accepted")
	}
}

func TestClassifyVMMExit(t *testing.T) {
	reaped := vmmExitStatus{Known: true}
	killed := vmmExitStatus{Known: true, Signaled: true}
	for _, c := range []struct {
		ev   memoryEvents
		ok   bool
		st   vmmExitStatus
		want string
	}{
		{memoryEvents{OOM: 1, OOMKill: 1}, true, killed, VMMExitOOMOwnLimit},
		{memoryEvents{OOM: 3, OOMKill: 1}, true, vmmExitStatus{}, VMMExitOOMOwnLimit},
		// OOM evidence is never relabelled as a requested stop.
		{memoryEvents{OOM: 1, OOMKill: 1}, true, vmmExitStatus{Known: true, Signaled: true, Requested: true}, VMMExitOOMOwnLimit},
		{memoryEvents{OOMKill: 1}, true, killed, VMMExitOOMAncestor},
		{memoryEvents{OOMKill: 1}, true, vmmExitStatus{Requested: true}, VMMExitOOMAncestor},
		// Reaching the leaf limit without a kill (reclaim succeeded) is not an OOM kill.
		{memoryEvents{OOM: 1}, true, killed, VMMExitSignaled},
		{memoryEvents{OOMKill: 1, OOM: 1}, false, killed, VMMExitSignaled},
		{memoryEvents{}, true, vmmExitStatus{Known: true, Signaled: true, Requested: true}, VMMExitRequested},
		{memoryEvents{}, true, vmmExitStatus{Requested: true}, VMMExitRequested},
		{memoryEvents{}, true, killed, VMMExitSignaled},
		{memoryEvents{}, true, reaped, VMMExitExited},
		{memoryEvents{}, true, vmmExitStatus{}, VMMExitUnknown},
		{memoryEvents{}, false, vmmExitStatus{}, VMMExitUnknown},
	} {
		if got := classifyVMMExit(c.ev, c.ok, c.st); got != c.want || !ValidVMMExitClass(got) {
			t.Fatal("wrong class", c, got)
		}
	}
	if ValidVMMExitClass("") || ValidVMMExitClass("oom") {
		t.Fatal("unknown class accepted")
	}
}

type vmmExitCarrier struct{ class string }

func (vmmExitCarrier) Error() string                  { return "carrier" }
func (c vmmExitCarrier) VMMExitClass() (string, bool) { return c.class, c.class != "" }

func TestVMMExitErrorFailsClosed(t *testing.T) {
	e := fmt.Errorf("inspect: %w", &VMMExitError{Class: VMMExitOOMOwnLimit})
	if !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("exit error lost its recovery-required meaning")
	}
	if class, ok := VMMExitClassOf(e); !ok || class != VMMExitOOMOwnLimit {
		t.Fatal("class not carried", class, ok)
	}
	if e.Error() != "inspect: owned runtime process exited: oom_killed_own_limit" {
		t.Fatal("unexpected text", e)
	}
	if _, ok := VMMExitClassOf(&VMMExitError{Class: "invented"}); ok {
		t.Fatal("invalid class accepted")
	}
	if _, ok := VMMExitClassOf(ErrRecoveryRequired); ok {
		t.Fatal("plain recovery error carried a class")
	}
	if class, ok := VMMExitClassOf(fmt.Errorf("x: %w", vmmExitCarrier{VMMExitOOMAncestor})); !ok || class != VMMExitOOMAncestor {
		t.Fatal("carrier class not read", class, ok)
	}
	if _, ok := VMMExitClassOf(vmmExitCarrier{"invented"}); ok {
		t.Fatal("invalid carrier class accepted")
	}
}

func TestVMMExitReporter(t *testing.T) {
	var got []VMMExitReport
	SetVMMExitReporter(func(r VMMExitReport) { got = append(got, r) })
	defer SetVMMExitReporter(nil)
	reportVMMExit("0123456789abcdef0123456789abcdef", VMMExitOOMOwnLimit, memoryEvents{OOM: 2, OOMKill: 1}, true)
	reportVMMExit("0123456789abcdef0123456789abcdef", VMMExitUnknown, memoryEvents{OOM: 9}, false)
	if len(got) != 2 || got[0] != (VMMExitReport{"0123456789abcdef0123456789abcdef", VMMExitOOMOwnLimit, true, 2, 1, 0}) || got[1] != (VMMExitReport{OperationID: "0123456789abcdef0123456789abcdef", Class: VMMExitUnknown}) {
		t.Fatal("unexpected reports", got)
	}
	SetVMMExitReporter(nil)
	reportVMMExit("0123456789abcdef0123456789abcdef", VMMExitExited, memoryEvents{}, true)
	if len(got) != 2 {
		t.Fatal("removed reporter still called")
	}
}
