//go:build linux

package hostruntime

import (
	"path/filepath"
	"syscall"
)

// vmmExit classifies the end of this session's owned VMM from its own leaf
// cgroup's memory.events (still present until Stop removes the leaf) and the
// reaped status, if any. It reports each new class once. It reads only and
// never changes the session's lifecycle.
func (s *persistentSession) vmmExit() string {
	var ev memoryEvents
	ok := false
	if s.cg != "" {
		if raw, e := cgroupRead(filepath.Join(s.cg, "memory.events")); e == nil {
			ev, ok = parseMemoryEvents(raw)
		}
	}
	st := vmmExitStatus{Requested: s.exitRequested || s.forceSignalRequested}
	if s.command != nil && s.command.ProcessState != nil {
		st.Known = true
		if ws, isWait := s.command.ProcessState.Sys().(syscall.WaitStatus); isWait {
			st.Signaled = ws.Signaled()
		}
	}
	class := classifyVMMExit(ev, ok, st)
	if class != s.exitClass {
		s.exitClass = class
		reportVMMExit(s.id, class, ev, ok)
	}
	return class
}

// vmmExitError is ErrRecoveryRequired carrying the typed exit class.
func (s *persistentSession) vmmExitError() error {
	return &VMMExitError{Class: s.vmmExit()}
}
