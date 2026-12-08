//go:build linux

package hostruntime

// The path forms of the SEC-90 slice 4 operations, as they were before the
// slice (the base's guest_exec_retirement.go and guest_exec_job.go, renamed
// with a sec90Path prefix). TestSEC90Slice4BarriersMatchPathForms runs each
// product operation and its path form on identical fixtures and requires
// the same durable operations, in the same order, on the same tree.

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/guestexec"
)

func sec90PathReadExecRetirement(workspace string) (*execRetirementState, error) {
	return sec90PathReadExecRetirementWithSync(workspace, syncDir)
}
func sec90PathReadExecRetirementWithSync(workspace string, syncDirectory func(string) error) (*execRetirementState, error) {
	dir := filepath.Join(workspace, "exec-retirement")
	if _, e := os.Lstat(dir); os.IsNotExist(e) {
		return nil, nil
	}
	if e := trusted(dir, true); e != nil {
		return nil, e
	}
	files, e := sec90PathBoundedRetirementDirectory(dir)
	if e != nil {
		return nil, e
	}
	for _, f := range files {
		if f.Name() != "state.json" && f.Name() != "state.pending.json" {
			return nil, ErrRecoveryRequired
		}
	}
	var old *execRetirementState
	var state execRetirementState
	e = execRead(filepath.Join(dir, "state.json"), &state)
	if e == nil {
		if !state.valid() {
			return nil, ErrRecoveryRequired
		}
		old = &state
	} else if !os.IsNotExist(e) {
		return nil, e
	}
	var pending execRetirementState
	e = execRead(filepath.Join(dir, "state.pending.json"), &pending)
	if os.IsNotExist(e) {
		if old == nil {
			return nil, ErrRecoveryRequired
		}
		if e = syncDirectory(dir); e != nil {
			return nil, e
		}
		return old, nil
	}
	if e != nil || !retirementTransition(old, &pending) {
		return nil, ErrRecoveryRequired
	}
	if e = os.Rename(filepath.Join(dir, "state.pending.json"), filepath.Join(dir, "state.json")); e != nil {
		return nil, e
	}
	if e = syncDirectory(dir); e != nil {
		return nil, e
	}
	return &pending, nil
}
func sec90PathWriteExecRetirement(workspace string, old, next *execRetirementState) error {
	return sec90PathWriteExecRetirementWithSync(workspace, old, next, syncDir)
}
func sec90PathWriteExecRetirementWithSync(workspace string, old, next *execRetirementState, syncDirectory func(string) error) error {
	if !retirementTransition(old, next) {
		return ErrRecoveryRequired
	}
	dir := filepath.Join(workspace, "exec-retirement")
	if e := os.Mkdir(dir, 0700); e != nil && !os.IsExist(e) {
		return e
	}
	if e := trusted(dir, true); e != nil {
		return e
	}
	if e := syncDirectory(workspace); e != nil {
		return e
	}
	if e := writeExclusive(dir, "state.pending.json", next); e != nil {
		return e
	}
	if e := os.Rename(filepath.Join(dir, "state.pending.json"), filepath.Join(dir, "state.json")); e != nil {
		return e
	}
	return syncDirectory(dir)
}
func sec90PathRetireExec(m *PersistentManager, ctx context.Context, c guestexec.RetirementCommand, g executiongrant.Grant, public string) (guestexec.RetirementReceipt, error) {
	var empty guestexec.RetirementReceipt
	hash, e := c.SHA256()
	if e != nil {
		return empty, e
	}
	if e = executiongrant.VerifyExecRetirementFor(public, g, hash, c.NodeID, c.NodeGenerationSHA256, c.OwnerOperationID, c.RetirementID, time.Now().UTC()); e != nil {
		return empty, e
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.ctx.Err() != nil || ctx.Err() != nil || m.guestExecPending() {
		return empty, ErrBusy
	}
	if m.lock == nil {
		lock, e := persistentProfileLock(m.p)
		if e != nil {
			return empty, e
		}
		defer lock.Close()
	}
	if e = executiongrant.VerifyExecRetirementFor(public, g, hash, c.NodeID, c.NodeGenerationSHA256, c.OwnerOperationID, c.RetirementID, time.Now().UTC()); e != nil {
		return empty, e
	}
	state, e := sec90PathReadExecRetirement(m.p.Workspace)
	if e != nil {
		return empty, e
	}
	same := false
	if state != nil {
		oldHash, _ := state.Command.SHA256()
		same = oldHash == hash
		if same && state.Receipt != nil {
			return *state.Receipt, nil
		}
		if !same && state.Receipt == nil {
			return empty, ErrProfileConflict
		}
	}
	dir, e := execDirectory(m.p.Workspace)
	if e != nil {
		return empty, e
	}
	if !same {
		now := time.Now().UTC()
		if c.RejectThroughUnix > now.Add(-30*time.Minute).Unix() {
			return empty, ErrProfileConflict
		}
		next := &execRetirementState{Version: 1, Command: c}
		if !retirementTransition(state, next) {
			return empty, ErrProfileConflict
		}
		records, e := execInventory(dir, now)
		if e != nil {
			return empty, e
		}
		for _, entry := range c.Entries {
			in, ok := records[entry.ExecID]
			if !ok || !execTerminalMatches(in, entry) || now.Before(in.RetainUntil) {
				return empty, ErrProfileConflict
			}
			var terminal guestexec.RetirementEntry
			if execRead(filepath.Join(dir, entry.ExecID+".terminal.json"), &terminal) != nil || !reflect.DeepEqual(terminal, entry) {
				return empty, ErrProfileConflict
			}
		}
		if e = sec90PathWriteExecRetirement(m.p.Workspace, state, next); e != nil {
			return empty, e
		}
		state = next
	}
	// The durable pending command proves all entries were validated before any
	// removal. Missing files are permissible only on this exact pending replay.
	for _, entry := range c.Entries {
		for _, kind := range []string{"result", "expired", "terminal", "intent"} {
			path := filepath.Join(dir, entry.ExecID+"."+kind+".json")
			e = sec90PathValidateRetiredExecFile(path, kind, entry)
			if os.IsNotExist(e) {
				continue
			}
			if e != nil {
				return empty, e
			}
			if e = os.Remove(path); e != nil {
				return empty, e
			}
		}
	}
	if e = syncDir(dir); e != nil {
		return empty, e
	}
	receipt := guestexec.RetirementReceipt{RetiredCount: c.RetiredBefore + uint64(len(c.Entries)), Version: 1, RetirementID: c.RetirementID, CommandSHA256: hash, OwnerOperationID: c.OwnerOperationID, Sequence: c.Sequence, RejectThroughUnix: c.RejectThroughUnix, CompletedAt: time.Now().UTC()}
	next := &execRetirementState{Version: 1, Command: c, Receipt: &receipt}
	if e = sec90PathWriteExecRetirement(m.p.Workspace, state, next); e != nil {
		return empty, e
	}
	return receipt, nil
}
func sec90PathValidateRetiredExecFile(path, kind string, entry guestexec.RetirementEntry) error {
	switch kind {
	case "intent":
		var in guestExecIntent
		if e := execRead(path, &in); e != nil {
			return e
		}
		if !execTerminalMatches(in, entry) {
			return ErrRecoveryRequired
		}
	case "terminal":
		var terminal guestexec.RetirementEntry
		if e := execRead(path, &terminal); e != nil {
			return e
		}
		if terminal.ExecID != entry.ExecID || terminal.CommandSHA256 != entry.CommandSHA256 || terminal.StartOperationID != entry.StartOperationID || terminal.RequestWindowUnix != entry.RequestWindowUnix || !terminal.ExpiresAt.Equal(entry.ExpiresAt) || terminal.ResultSHA256 != entry.ResultSHA256 || terminal.Status != entry.Status {
			return ErrRecoveryRequired
		}
	case "result":
		var result guestexec.Result
		if e := execRead(path, &result); e != nil {
			return e
		}
		hash, e := guestexec.ResultSHA256(result)
		if e != nil || hash != entry.ResultSHA256 {
			return ErrRecoveryRequired
		}
	case "expired":
		var r guestexec.Result
		if e := execRead(path, &r); e != nil {
			return e
		}
		if r.Version != 1 || r.ExecID != entry.ExecID || r.CommandSHA256 != entry.CommandSHA256 || r.Status != "rejected" || r.ErrorCode != "result_expired" || !r.CompletedAt.Equal(entry.ExpiresAt.Add(guestexec.ResultLifetime)) || r.ExitCode != nil || r.TimedOut || r.Canceled || r.Truncated || len(r.Stdout)+len(r.Stderr) != 0 {
			return ErrRecoveryRequired
		}
	default:
		return ErrRecoveryRequired
	}
	return nil
}

func sec90PathBoundedRetirementDirectory(dir string) ([]os.DirEntry, error) {
	f, e := os.Open(dir)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	entries, e := f.ReadDir(3)
	if e != nil && e != io.EOF {
		return nil, e
	}
	if len(entries) > 2 {
		return nil, ErrRecoveryRequired
	}
	return entries, nil
}

func sec90PathGuestJobDirectory(workspace string) (string, error) {
	if e := trusted(workspace, true); e != nil {
		return "", e
	}
	dir := filepath.Join(workspace, "guest-exec-jobs")
	if e := os.Mkdir(dir, 0700); e != nil && !os.IsExist(e) {
		return "", e
	}
	if e := trusted(dir, true); e != nil {
		return "", e
	}
	st, e := os.Lstat(dir)
	if e != nil || st.Mode().Perm() != 0700 {
		return "", ErrRecoveryRequired
	}
	return dir, syncDir(workspace)
}

func sec90PathGuestJobInventory(dir string, now time.Time) (map[string]guestJobIntent, error) {
	file, e := os.Open(dir)
	if e != nil {
		return nil, e
	}
	entries, e := file.ReadDir(guestJobLimit*2 + 1)
	file.Close()
	if e != nil && !errors.Is(e, io.EOF) {
		return nil, e
	}
	if len(entries) > guestJobLimit*2 {
		return nil, ErrRecoveryRequired
	}
	out := map[string]guestJobIntent{}
	removed := false
	for _, entry := range entries {
		match := guestJobFile.FindStringSubmatch(entry.Name())
		if match == nil {
			return nil, ErrRecoveryRequired
		}
		var in guestJobIntent
		if e = execRead(filepath.Join(dir, entry.Name()), &in); e != nil {
			return nil, e
		}
		if in.Version != 1 || in.JobID != match[1] || !digestPattern.MatchString(in.CommandSHA256) || !operationPattern.MatchString(in.StartOperationID) || !guestEpochPattern.MatchString(in.AgentEpoch) || in.StartedAt.IsZero() || !in.RetainUntil.After(in.StartedAt) {
			return nil, ErrRecoveryRequired
		}
		if !now.Before(in.RetainUntil) {
			if e = os.Remove(filepath.Join(dir, entry.Name())); e != nil {
				return nil, e
			}
			removed = true
			continue
		}
		out[in.JobID] = in
	}
	if removed {
		if e = syncDir(dir); e != nil {
			return nil, e
		}
	}
	return out, nil
}
