package hostruntime

import (
	"errors"
	"strconv"
	"strings"
	"sync/atomic"
)

// VMM exit classes (INS-04). A class is diagnostic evidence about why an
// owned Firecracker process is gone. It never authorizes a restart, an
// adoption, a cleanup or a capacity release: every caller keeps the
// fail-closed ErrRecoveryRequired / stop / recovery contract it had.
const (
	// The VM's own leaf cgroup hit its memory.max and the kernel killed the
	// VMM: the guest (plus VMM overhead) outgrew its admitted shape.
	VMMExitOOMOwnLimit = "oom_killed_own_limit"
	// The VMM was OOM-killed but its own leaf never hit memory.max: an
	// ancestor limit or global memory pressure chose it (noisy neighbour or
	// ancestor capacity exhaustion).
	VMMExitOOMAncestor = "oom_killed_ancestor"
	// The helper had already asked the process to stop.
	VMMExitRequested = "requested_stop"
	// Unrequested exit by a signal, or by status, without OOM evidence.
	VMMExitSignaled = "signaled"
	VMMExitExited   = "exited"
	// The process is gone but neither OOM counters nor status are known.
	VMMExitUnknown = "unknown"
)

var vmmExitClasses = enumSet(VMMExitOOMOwnLimit, VMMExitOOMAncestor, VMMExitRequested, VMMExitSignaled, VMMExitExited, VMMExitUnknown)

// ValidVMMExitClass reports whether class is one of the fixed classes.
func ValidVMMExitClass(class string) bool { return vmmExitClasses[class] }

// memoryEvents is the hierarchical cgroup v2 memory.events of a runtime
// leaf. oom counts this cgroup reaching its own memory.max; oom_kill counts
// processes in this cgroup killed by any OOM killer (own, ancestor or
// global); oom_group_kill counts memory.oom.group kills.
type memoryEvents struct {
	OOM, OOMKill, OOMGroupKill uint64
}

// parseMemoryEvents accepts the kernel's "key value" lines. Each of oom and
// oom_kill must appear exactly once; unknown keys (low, high, max, ...) are
// skipped; duplicates or non-canonical numbers refuse.
func parseMemoryEvents(raw string) (memoryEvents, bool) {
	var ev memoryEvents
	if len(raw) == 0 || len(raw) > 4096 || !strings.HasSuffix(raw, "\n") {
		return ev, false
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(raw, "\n"), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || line != f[0]+" "+f[1] || seen[f[0]] {
			return memoryEvents{}, false
		}
		seen[f[0]] = true
		n, e := strconv.ParseUint(f[1], 10, 64)
		if e != nil || strconv.FormatUint(n, 10) != f[1] {
			return memoryEvents{}, false
		}
		switch f[0] {
		case "oom":
			ev.OOM = n
		case "oom_kill":
			ev.OOMKill = n
		case "oom_group_kill":
			ev.OOMGroupKill = n
		}
	}
	if !seen["oom"] || !seen["oom_kill"] {
		return memoryEvents{}, false
	}
	return ev, true
}

// vmmExitStatus is what the helper knows of an owned process's end.
// Known is false while the process has not been reaped.
type vmmExitStatus struct {
	Known     bool
	Signaled  bool
	Requested bool
}

// classifyVMMExit applies one fixed rule. Kernel OOM evidence in the VM's
// own leaf wins over everything else, including a helper stop request that
// raced with it, so an OOM kill is never relabelled as an ordinary stop:
//
//  1. oom_kill > 0 and oom > 0 -> oom_killed_own_limit
//  2. oom_kill > 0             -> oom_killed_ancestor
//  3. helper requested stop    -> requested_stop
//  4. reaped by a signal       -> signaled
//  5. reaped with a status     -> exited
//  6. otherwise                -> unknown
func classifyVMMExit(ev memoryEvents, evOK bool, st vmmExitStatus) string {
	switch {
	case evOK && ev.OOMKill > 0 && ev.OOM > 0:
		return VMMExitOOMOwnLimit
	case evOK && ev.OOMKill > 0:
		return VMMExitOOMAncestor
	case st.Requested:
		return VMMExitRequested
	case st.Known && st.Signaled:
		return VMMExitSignaled
	case st.Known:
		return VMMExitExited
	default:
		return VMMExitUnknown
	}
}

// VMMExitError reports that an owned VMM is gone, with its typed class. It
// unwraps to ErrRecoveryRequired so every existing errors.Is check keeps its
// fail-closed meaning, and its text is fixed.
type VMMExitError struct{ Class string }

func (e *VMMExitError) Error() string {
	return "owned runtime process exited: " + e.Class
}
func (e *VMMExitError) Unwrap() error { return ErrRecoveryRequired }

// VMMExitCauser is implemented by errors that carry a decoded VMM exit
// class, such as the helper client's rejection error.
type VMMExitCauser interface {
	VMMExitClass() (string, bool)
}

// VMMExitClassOf returns the valid VMM exit class carried by err, if any.
func VMMExitClassOf(err error) (string, bool) {
	var exit *VMMExitError
	if errors.As(err, &exit) && exit != nil && ValidVMMExitClass(exit.Class) {
		return exit.Class, true
	}
	var carrier VMMExitCauser
	if errors.As(err, &carrier) && carrier != nil {
		if class, ok := carrier.VMMExitClass(); ok && ValidVMMExitClass(class) {
			return class, true
		}
	}
	return "", false
}

// VMMExitReport is one classified VMM exit: the class and the leaf's
// memory.events counters (Events false when they could not be read).
type VMMExitReport struct {
	OperationID                string
	Class                      string
	Events                     bool
	OOM, OOMKill, OOMGroupKill uint64
}

var vmmExitReporter atomic.Pointer[func(VMMExitReport)]

// SetVMMExitReporter installs the initialized helper's sink for classified
// VMM exits (its service journal); nil removes it. A report is evidence
// only and the reporter must not act on it.
func SetVMMExitReporter(report func(VMMExitReport)) {
	if report == nil {
		vmmExitReporter.Store(nil)
		return
	}
	vmmExitReporter.Store(&report)
}

func reportVMMExit(id, class string, ev memoryEvents, ok bool) {
	report := vmmExitReporter.Load()
	if report == nil {
		return
	}
	r := VMMExitReport{OperationID: id, Class: class, Events: ok}
	if ok {
		r.OOM, r.OOMKill, r.OOMGroupKill = ev.OOM, ev.OOMKill, ev.OOMGroupKill
	}
	(*report)(r)
}
