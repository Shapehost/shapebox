package hostruntime

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"time"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/guestexec"
)

func execTerminalMatches(in guestExecIntent, e guestexec.RetirementEntry) bool {
	return in.Version == 2 && e.ExecID == in.ExecID && e.CommandSHA256 == in.CommandSHA256 && e.StartOperationID == in.StartOperationID && e.RequestWindowUnix == in.RequestWindowUnix && e.ExpiresAt.Equal(in.RetainUntil.Add(-guestexec.ResultLifetime)) && e.Status == "completed" && digestPattern.MatchString(e.ResultSHA256)
}

// preserveExecTerminalAt publishes the retirement terminal of a completed
// version 2 exec below the journal directory descriptor (SEC-86, SEC-90).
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
// writer, execRetirementJournal.write, keeps one committed file, state.json,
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

// execRetirementOpenedHook is test-only: when set, it is called with every
// directory descriptor the SEC-90 slice 4 operations pin or open (the
// workspace, the exec retirement directory, the guest exec and job
// journals), so a test can move the opened directory away inside a product
// call. It is nil in production and never configured from
// the environment.
var execRetirementOpenedHook func(*os.File)

// execRetirementJournal is the exec retirement directory of one workspace
// (SEC-90 slice 4). The workspace is pinned once, without following a final
// symlink, and the directory is opened below it with openat2
// (RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS); its listing,
// reads, the create of the pending state, the rename over state.json and
// the barriers all act below those descriptors, so an exchange of the
// workspace or the directory after the open cannot redirect them. There is
// no fallback to a path: without openat2 the open refuses.
type execRetirementJournal struct {
	workspace string
	// root is the pinned workspace, nil when the workspace is absent.
	root *os.File
	// dir is the retirement directory, nil when it is absent.
	dir *os.File
}

// openExecRetirement pins workspace and opens its retirement directory
// below it. A missing workspace or directory is not an error (dir is nil),
// as a missing directory was not for the path reads; a symlink or another
// object in either place is trusted's refusal.
func openExecRetirement(workspace string) (*execRetirementJournal, error) {
	j := &execRetirementJournal{workspace: workspace}
	root, e := openJournalRoot(workspace)
	if os.IsNotExist(e) {
		return j, nil
	}
	if journalLinkRefused(e) {
		return nil, errUntrustedNamespace
	}
	if e != nil {
		return nil, e
	}
	j.root = root
	if execRetirementOpenedHook != nil {
		execRetirementOpenedHook(root)
	}
	if e = j.openDir(); e != nil && !os.IsNotExist(e) {
		root.Close()
		return nil, e
	}
	return j, nil
}

// openDir opens the retirement directory below the pinned workspace.
func (j *execRetirementJournal) openDir() error {
	d, e := openJournalBeneath(j.root, execRetirementFamily)
	if journalLinkRefused(e) {
		return errUntrustedNamespace
	}
	if e != nil {
		return e
	}
	j.dir = d
	if execRetirementOpenedHook != nil {
		execRetirementOpenedHook(d)
	}
	return nil
}

// trusted is trusted(dir, true) for the pinned directories: the workspace
// and its ancestors by path, as before, and the pinned workspace and the
// retirement directory on their descriptors (root-owned directories that
// are not group- or other-writable).
func (j *execRetirementJournal) trusted() error {
	if e := trusted(j.workspace, true); e != nil {
		return e
	}
	for _, f := range []*os.File{j.root, j.dir} {
		st, e := journalStat(f)
		if e != nil {
			return e
		}
		if !journalTrustedDirectory(st) {
			return errUntrustedNamespace
		}
	}
	return nil
}

// Close closes the pinned descriptors.
func (j *execRetirementJournal) Close() {
	if j.dir != nil {
		j.dir.Close()
	}
	if j.root != nil {
		j.root.Close()
	}
}

// A single fixed pending file prevents unbounded crash debris. It is promoted
// only when it is a valid successor of the committed state; invalid partial
// writes fail closed and require explicit recovery rather than losing a fence.
func readExecRetirement(workspace string) (*execRetirementState, error) {
	j, e := openExecRetirement(workspace)
	if e != nil {
		return nil, e
	}
	defer j.Close()
	return j.read(syncJournalDir)
}

// read is readExecRetirement below the pinned directory; syncDirectory is
// the directory barrier (syncJournalDir in production).
func (j *execRetirementJournal) read(syncDirectory func(*os.File) error) (*execRetirementState, error) {
	if j.dir == nil {
		return nil, nil
	}
	if e := j.trusted(); e != nil {
		return nil, e
	}
	files, e := boundedRetirementAt(j.dir)
	if e != nil {
		return nil, e
	}
	for _, f := range files {
		if f != "state.json" && f != "state.pending.json" {
			return nil, ErrRecoveryRequired
		}
	}
	var old *execRetirementState
	var state execRetirementState
	e = execReadAt(j.dir, "state.json", &state)
	if e == nil {
		if !state.valid() {
			return nil, ErrRecoveryRequired
		}
		old = &state
	} else if !os.IsNotExist(e) {
		return nil, e
	}
	var pending execRetirementState
	e = execReadAt(j.dir, "state.pending.json", &pending)
	if os.IsNotExist(e) {
		if old == nil {
			return nil, ErrRecoveryRequired
		}
		if e = syncDirectory(j.dir); e != nil {
			return nil, e
		}
		return old, nil
	}
	if e != nil || !retirementTransition(old, &pending) {
		return nil, ErrRecoveryRequired
	}
	if e = renameJournalAt(j.dir, "state.pending.json", "state.json"); e != nil {
		return nil, e
	}
	if e = syncDirectory(j.dir); e != nil {
		return nil, e
	}
	return &pending, nil
}

// write publishes next below the pinned directory, creating the directory
// below the pinned workspace if it is absent: the workspace barrier, the
// pending state created exclusively and made durable, its rename over
// state.json and the directory barrier, in the order the path writer used.
func (j *execRetirementJournal) write(old, next *execRetirementState, syncDirectory func(*os.File) error) error {
	if !retirementTransition(old, next) {
		return ErrRecoveryRequired
	}
	if j.root == nil {
		return &os.PathError{Op: "mkdirat", Path: filepath.Join(j.workspace, execRetirementFamily), Err: syscall.ENOENT}
	}
	if j.dir == nil {
		if e := mkdirJournalAt(j.root, execRetirementFamily); e != nil && !os.IsExist(e) {
			return e
		}
		if e := j.openDir(); e != nil {
			return e
		}
	}
	if e := j.trusted(); e != nil {
		return e
	}
	if e := syncDirectory(j.root); e != nil {
		return e
	}
	if e := writeExclusiveAt(j.dir, "state.pending.json", next); e != nil {
		return e
	}
	if e := renameJournalAt(j.dir, "state.pending.json", "state.json"); e != nil {
		return e
	}
	return syncDirectory(j.dir)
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
	// The retirement directory is pinned once and held from the read of the
	// committed state to the last write; the guest exec journal is opened
	// once and its records are read and removed below it (SEC-90 slice 4).
	retirement, e := openExecRetirement(m.p.Workspace)
	if e != nil {
		return empty, e
	}
	defer retirement.Close()
	state, e := retirement.read(syncJournalDir)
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
	// The guest exec journal is created and opened below the workspace the
	// retirement state was read from, so the records judged and removed are
	// that workspace's. The workspace path is checked as
	// createTrustedJournalAt checks it (trusted, every component).
	if retirement.root == nil {
		return empty, &os.PathError{Op: "open", Path: m.p.Workspace, Err: syscall.ENOENT}
	}
	if e = trusted(m.p.Workspace, true); e != nil {
		return empty, e
	}
	journal, e := createTrustedBeneath(retirement.root, "guest-exec")
	if e != nil {
		return empty, e
	}
	defer journal.Close()
	if execRetirementOpenedHook != nil {
		execRetirementOpenedHook(journal)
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
		records, e := execInventoryAt(journal, now)
		if e != nil {
			return empty, e
		}
		for _, entry := range c.Entries {
			in, ok := records[entry.ExecID]
			if !ok || !execTerminalMatches(in, entry) || now.Before(in.RetainUntil) {
				return empty, ErrProfileConflict
			}
			var terminal guestexec.RetirementEntry
			if execReadAt(journal, entry.ExecID+".terminal.json", &terminal) != nil || !reflect.DeepEqual(terminal, entry) {
				return empty, ErrProfileConflict
			}
		}
		if e = retirement.write(state, next, syncJournalDir); e != nil {
			return empty, e
		}
		state = next
	}
	// The durable pending command proves all entries were validated before any
	// removal. Missing files are permissible only on this exact pending replay.
	for _, entry := range c.Entries {
		for _, kind := range []string{"result", "expired", "terminal", "intent"} {
			name := entry.ExecID + "." + kind + ".json"
			e = validateRetiredExecFileAt(journal, name, kind, entry)
			if os.IsNotExist(e) {
				continue
			}
			if e != nil {
				return empty, e
			}
			if e = unlinkJournalAt(journal, name); e != nil {
				return empty, e
			}
		}
	}
	if e = syncJournalDir(journal); e != nil {
		return empty, e
	}
	receipt := guestexec.RetirementReceipt{RetiredCount: c.RetiredBefore + uint64(len(c.Entries)), Version: 1, RetirementID: c.RetirementID, CommandSHA256: hash, OwnerOperationID: c.OwnerOperationID, Sequence: c.Sequence, RejectThroughUnix: c.RejectThroughUnix, CompletedAt: time.Now().UTC()}
	next := &execRetirementState{Version: 1, Command: c, Receipt: &receipt}
	if e = retirement.write(state, next, syncJournalDir); e != nil {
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

// validateRetiredExecFileAt checks the retired record name of kind below
// the guest exec journal descriptor against entry.
func validateRetiredExecFileAt(dir *os.File, name, kind string, entry guestexec.RetirementEntry) error {
	switch kind {
	case "intent":
		var in guestExecIntent
		if e := execReadAt(dir, name, &in); e != nil {
			return e
		}
		if !execTerminalMatches(in, entry) {
			return ErrRecoveryRequired
		}
	case "terminal":
		var terminal guestexec.RetirementEntry
		if e := execReadAt(dir, name, &terminal); e != nil {
			return e
		}
		if terminal.ExecID != entry.ExecID || terminal.CommandSHA256 != entry.CommandSHA256 || terminal.StartOperationID != entry.StartOperationID || terminal.RequestWindowUnix != entry.RequestWindowUnix || !terminal.ExpiresAt.Equal(entry.ExpiresAt) || terminal.ResultSHA256 != entry.ResultSHA256 || terminal.Status != entry.Status {
			return ErrRecoveryRequired
		}
	case "result":
		var result guestexec.Result
		if e := execReadAt(dir, name, &result); e != nil {
			return e
		}
		hash, e := guestexec.ResultSHA256(result)
		if e != nil || hash != entry.ResultSHA256 {
			return ErrRecoveryRequired
		}
	case "expired":
		var r guestexec.Result
		if e := execReadAt(dir, name, &r); e != nil {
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
// The workspace is pinned once and the retirement directory and the guest
// exec journal are read below it (SEC-90 slice 4).
func VerifyExecRetirementHistory(workspace string) error {
	j, e := openExecRetirement(workspace)
	if e != nil {
		return e
	}
	defer j.Close()
	if j.dir == nil {
		return &os.PathError{Op: "openat2", Path: filepath.Join(workspace, execRetirementFamily), Err: syscall.ENOENT}
	}
	if e = j.trusted(); e != nil {
		return e
	}
	files, e := boundedRetirementAt(j.dir)
	if e != nil || len(files) != 1 || files[0] != "state.json" {
		return ErrRecoveryRequired
	}
	var state execRetirementState
	if execReadAt(j.dir, "state.json", &state) != nil || !state.valid() || state.Receipt == nil || state.Command.OwnerOperationID != filepath.Base(workspace) {
		return ErrRecoveryRequired
	}
	execs, e := openJournalBeneath(j.root, "guest-exec")
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return ErrRecoveryRequired
	}
	defer execs.Close()
	if execRetirementOpenedHook != nil {
		execRetirementOpenedHook(execs)
	}
	for _, entry := range state.Command.Entries {
		for _, kind := range []string{"intent", "result", "expired", "terminal"} {
			if _, e = lstatJournalAt(execs, entry.ExecID+"."+kind+".json"); !os.IsNotExist(e) {
				return ErrRecoveryRequired
			}
		}
	}
	return nil
}

// VerifyExecTerminalMetadata checks the retirement terminal at path and the
// records beside it. The terminal's directory is pinned once and every
// record is read below it (SEC-90 slice 4).
func VerifyExecTerminalMetadata(path string) error {
	dir, e := openJournalRoot(filepath.Dir(path))
	if e != nil {
		return e
	}
	defer dir.Close()
	if execRetirementOpenedHook != nil {
		execRetirementOpenedHook(dir)
	}
	name := filepath.Base(path)
	var entry guestexec.RetirementEntry
	if e := execReadAt(dir, name, &entry); e != nil {
		return e
	}
	if name != entry.ExecID+".terminal.json" {
		return ErrRecoveryRequired
	}
	var in guestExecIntent
	if e := execReadAt(dir, entry.ExecID+".intent.json", &in); e != nil {
		return e
	}
	if !execTerminalMatches(in, entry) {
		return ErrRecoveryRequired
	}
	result := entry.ExecID + ".result.json"
	if _, e := lstatJournalAt(dir, result); e == nil {
		return validateRetiredExecFileAt(dir, result, "result", entry)
	} else if !os.IsNotExist(e) {
		return e
	}
	return validateRetiredExecFileAt(dir, entry.ExecID+".expired.json", "expired", entry)
}

func execRetirementLifecycleFence(workspace string) error {
	j, e := openExecRetirement(workspace)
	if e != nil {
		return e
	}
	defer j.Close()
	if j.dir == nil {
		return nil
	}
	if e = j.trusted(); e != nil {
		return e
	}
	files, e := boundedRetirementAt(j.dir)
	if e != nil || len(files) != 1 || files[0] != "state.json" {
		return ErrRecoveryRequired
	}
	var state execRetirementState
	if execReadAt(j.dir, "state.json", &state) != nil || !state.valid() || state.Receipt == nil {
		return ErrRecoveryRequired
	}
	return nil
}

// boundedRetirementAt lists at most three names of the retirement directory
// below its descriptor and refuses more than two.
func boundedRetirementAt(dir *os.File) ([]string, error) {
	names, e := listJournalAt(dir, 3)
	if e != nil {
		return nil, e
	}
	if len(names) > 2 {
		return nil, ErrRecoveryRequired
	}
	return names, nil
}
