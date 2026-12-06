package hostruntime

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/guestexec"
)

func execTerminalMatches(in guestExecIntent, e guestexec.RetirementEntry) bool {
	return in.Version == 2 && e.ExecID == in.ExecID && e.CommandSHA256 == in.CommandSHA256 && e.StartOperationID == in.StartOperationID && e.RequestWindowUnix == in.RequestWindowUnix && e.ExpiresAt.Equal(in.RetainUntil.Add(-guestexec.ResultLifetime)) && e.Status == "completed" && digestPattern.MatchString(e.ResultSHA256)
}
func preserveExecTerminal(dir string, in guestExecIntent) error {
	if in.Version != 2 {
		return nil
	}
	journal, err := openExecJournal(dir)
	if err != nil {
		return err
	}
	defer journal.Close()
	return preserveExecTerminalAt(journal, in)
}

// preserveExecTerminalAt is preserveExecTerminal below the journal directory
// descriptor (SEC-86).
func preserveExecTerminalAt(journal *os.File, in guestExecIntent) error {
	if in.Version != 2 {
		return nil
	}
	terminal := in.ExecID + ".terminal.json"
	var existing guestexec.RetirementEntry
	err := execReadAt(journal, terminal, &existing)
	if err == nil {
		if !execTerminalMatches(in, existing) {
			return ErrRecoveryRequired
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return err
	}
	var r guestexec.Result
	err = execReadAt(journal, in.ExecID+".result.json", &r)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if r.Status != "completed" || r.RetirementVersion != 1 {
		return nil
	}
	if r.Version != 1 || r.ExecID != in.ExecID || r.CommandSHA256 != in.CommandSHA256 || !r.StartedAt.Equal(in.StartedAt) || r.CompletedAt.Before(r.StartedAt) || r.ExitCode == nil || r.ErrorCode != "" || len(r.Stdout)+len(r.Stderr) > guestexec.MaxOutputBytes {
		return ErrRecoveryRequired
	}
	hash, err := guestexec.ResultSHA256(r)
	if err != nil {
		return err
	}
	e := guestexec.RetirementEntry{ExecID: in.ExecID, CommandSHA256: in.CommandSHA256, StartOperationID: in.StartOperationID, RequestWindowUnix: in.RequestWindowUnix, ExpiresAt: in.RetainUntil.Add(-guestexec.ResultLifetime), ResultSHA256: hash, Status: r.Status}
	return writeExclusiveAt(journal, terminal, e)
}

// execRetirementFamily is the owner's guest exec retention fence. Its only
// writer, writeExecRetirementWithSync, keeps one committed file, state.json,
// and one transient successor, state.pending.json, which it renames over
// state.json.
const execRetirementFamily = "exec-retirement"

type execRetirementState struct {
	Version int                          `json:"version"`
	Command guestexec.RetirementCommand  `json:"command"`
	Receipt *guestexec.RetirementReceipt `json:"receipt,omitempty"`
}

func (s execRetirementState) valid() bool {
	return s.Version == 1 && s.Command.Validate() == nil && (s.Receipt == nil || s.Receipt.ValidateFor(s.Command) == nil)
}
func retirementTransition(old, next *execRetirementState) bool {
	if next == nil || !next.valid() {
		return false
	}
	if old == nil {
		return next.Command.Sequence == 1 && next.Command.RetiredBefore == 0 && next.Receipt == nil
	}
	if !old.valid() {
		return false
	}
	a, _ := old.Command.SHA256()
	b, _ := next.Command.SHA256()
	if a == b {
		return (old.Receipt == nil && next.Receipt != nil) || reflect.DeepEqual(old, next)
	}
	return old.Receipt != nil && next.Command.RetiredBefore == old.Receipt.RetiredCount && next.Receipt == nil && next.Command.Sequence == old.Command.Sequence+1 && next.Command.OwnerOperationID == old.Command.OwnerOperationID && next.Command.NodeID == old.Command.NodeID && next.Command.RejectThroughUnix >= old.Command.RejectThroughUnix
}

// A single fixed pending file prevents unbounded crash debris. It is promoted
// only when it is a valid successor of the committed state; invalid partial
// writes fail closed and require explicit recovery rather than losing a fence.
func readExecRetirement(workspace string) (*execRetirementState, error) {
	return readExecRetirementWithSync(workspace, syncDir)
}
func readExecRetirementWithSync(workspace string, syncDirectory func(string) error) (*execRetirementState, error) {
	dir := filepath.Join(workspace, "exec-retirement")
	if _, e := os.Lstat(dir); os.IsNotExist(e) {
		return nil, nil
	}
	if e := trusted(dir, true); e != nil {
		return nil, e
	}
	files, e := boundedRetirementDirectory(dir)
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
func writeExecRetirement(workspace string, old, next *execRetirementState) error {
	return writeExecRetirementWithSync(workspace, old, next, syncDir)
}
func writeExecRetirementWithSync(workspace string, old, next *execRetirementState, syncDirectory func(string) error) error {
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
func (m *PersistentManager) RetireExec(ctx context.Context, c guestexec.RetirementCommand, g executiongrant.Grant, public string) (guestexec.RetirementReceipt, error) {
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
	state, e := readExecRetirement(m.p.Workspace)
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
		if e = writeExecRetirement(m.p.Workspace, state, next); e != nil {
			return empty, e
		}
		state = next
	}
	// The durable pending command proves all entries were validated before any
	// removal. Missing files are permissible only on this exact pending replay.
	for _, entry := range c.Entries {
		for _, kind := range []string{"result", "expired", "terminal", "intent"} {
			path := filepath.Join(dir, entry.ExecID+"."+kind+".json")
			e = validateRetiredExecFile(path, kind, entry)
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
	if e = writeExecRetirement(m.p.Workspace, state, next); e != nil {
		return empty, e
	}
	return receipt, nil
}
func (f *PersistentFleet) RetireExec(ctx context.Context, c guestexec.RetirementCommand, g executiongrant.Grant, public string) (guestexec.RetirementReceipt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return guestexec.RetirementReceipt{}, ErrRecoveryRequired
	}
	m, entry, e := f.lookup(c.OwnerOperationID)
	if e != nil {
		return guestexec.RetirementReceipt{}, e
	}
	if entry.Owner != c.OwnerOperationID || f.checkpointActivities[entry.Owner] != nil {
		return guestexec.RetirementReceipt{}, ErrBusy
	}
	return m.RetireExec(ctx, c, g, public)
}

func validateRetiredExecFile(path, kind string, entry guestexec.RetirementEntry) error {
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

// VerifyExecRetirementHistory is read-only: pending or incomplete retirement
// cannot serve as drain evidence, including a rename pending after a crash.
func VerifyExecRetirementHistory(workspace string) error {
	dir := filepath.Join(workspace, "exec-retirement")
	if e := trusted(dir, true); e != nil {
		return e
	}
	files, e := boundedRetirementDirectory(dir)
	if e != nil || len(files) != 1 || files[0].Name() != "state.json" {
		return ErrRecoveryRequired
	}
	var state execRetirementState
	if execRead(filepath.Join(dir, "state.json"), &state) != nil || !state.valid() || state.Receipt == nil || state.Command.OwnerOperationID != filepath.Base(workspace) {
		return ErrRecoveryRequired
	}
	for _, entry := range state.Command.Entries {
		for _, kind := range []string{"intent", "result", "expired", "terminal"} {
			if _, e = os.Lstat(filepath.Join(workspace, "guest-exec", entry.ExecID+"."+kind+".json")); !os.IsNotExist(e) {
				return ErrRecoveryRequired
			}
		}
	}
	return nil
}
func VerifyExecTerminalMetadata(path string) error {
	var entry guestexec.RetirementEntry
	if e := execRead(path, &entry); e != nil {
		return e
	}
	if filepath.Base(path) != entry.ExecID+".terminal.json" {
		return ErrRecoveryRequired
	}
	var in guestExecIntent
	if e := execRead(filepath.Join(filepath.Dir(path), entry.ExecID+".intent.json"), &in); e != nil {
		return e
	}
	if !execTerminalMatches(in, entry) {
		return ErrRecoveryRequired
	}
	result := filepath.Join(filepath.Dir(path), entry.ExecID+".result.json")
	if _, e := os.Lstat(result); e == nil {
		return validateRetiredExecFile(result, "result", entry)
	} else if !os.IsNotExist(e) {
		return e
	}
	return validateRetiredExecFile(filepath.Join(filepath.Dir(path), entry.ExecID+".expired.json"), "expired", entry)
}

func execRetirementLifecycleFence(workspace string) error {
	dir := filepath.Join(workspace, "exec-retirement")
	if _, e := os.Lstat(dir); os.IsNotExist(e) {
		return nil
	}
	if e := trusted(dir, true); e != nil {
		return e
	}
	files, e := boundedRetirementDirectory(dir)
	if e != nil || len(files) != 1 || files[0].Name() != "state.json" {
		return ErrRecoveryRequired
	}
	var state execRetirementState
	if execRead(filepath.Join(dir, "state.json"), &state) != nil || !state.valid() || state.Receipt == nil {
		return ErrRecoveryRequired
	}
	return nil
}

func boundedRetirementDirectory(dir string) ([]os.DirEntry, error) {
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
