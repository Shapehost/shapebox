package hostruntime

import (
	"context"
	"errors"
	"github.com/ccycv/agents-cloud/internal/androidops"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/guestexec"
	"github.com/ccycv/agents-cloud/internal/guestprotocol"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const guestExecLimit = 1024

type guestExecActivity struct {
	id     string
	cancel context.CancelFunc
	done   chan struct{}
}
type guestExecBackend interface {
	Exec(context.Context, guestprotocol.Request) (guestprotocol.Response, error)
}
type guestExecIntent struct {
	Version           int       `json:"version"`
	ExecID            string    `json:"exec_id"`
	CommandSHA256     string    `json:"command_sha256"`
	StartOperationID  string    `json:"start_operation_id"`
	StartedAt         time.Time `json:"started_at"`
	RetainUntil       time.Time `json:"retain_until"`
	RequestWindowUnix int64     `json:"request_window_unix,omitempty"`
}

func execRead(path string, out any) error {
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	return execDecode(os.NewFile(uintptr(fd), path), out)
}

// execReadAt is execRead for the record name below the journal directory
// descriptor (SEC-86).
func execReadAt(dir *os.File, name string, out any) error {
	file, e := openJournalAt(dir, name, unix.O_RDONLY|unix.O_NONBLOCK)
	if e != nil {
		return e
	}
	return execDecode(file, out)
}

// execDecode checks and decodes an opened exec record and closes it.
func execDecode(file *os.File, out any) error {
	defer file.Close()
	var st unix.Stat_t
	if e := unix.Fstat(int(file.Fd()), &st); e != nil {
		return e
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0777 != 0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Size > 65536 {
		return ErrRecoveryRequired
	}
	raw := make([]byte, st.Size)
	if _, e := file.ReadAt(raw, 0); e != nil && len(raw) > 0 {
		return e
	}
	if e := decode(raw, out); e != nil {
		return ErrRecoveryRequired
	}
	return file.Sync()
}

// execDirectory creates the guest exec journal directory and checks it
// beneath the pinned workspace (createTrustedJournal). The returned path is
// for the journal's writers; its readers reopen it by descriptor
// (openExecJournal).
func execDirectory(workspace string) (string, error) {
	return createTrustedJournal(workspace, "guest-exec")
}

// openExecJournal opens the guest exec journal directory that execDirectory
// returned beneath its pinned workspace (SEC-86).
func openExecJournal(dir string) (*os.File, error) {
	return openTrustedJournal(filepath.Dir(dir), filepath.Base(dir))
}

// Intent/hash tombstones are permanent within a bounded per-owner journal. A
// missing result never authorizes another send. Retrieval expires at RetainUntil.
// Physical output removal occurs on journal access or the 30-second sweep of an
// instantiated live manager. Offline or uninstantiated owners can retain files
// until their next access; this is not a universal physical-deletion deadline.
// Removal first publishes a durable tombstone.
//
// The journal is read by descriptor beneath the pinned workspace (SEC-86):
// the directory, its records, the repairs it writes and its barrier.
func execInventory(dir string, now time.Time) (map[string]guestExecIntent, error) {
	journal, e := openExecJournal(dir)
	if e != nil {
		return nil, e
	}
	defer journal.Close()
	return execInventoryAt(journal, now)
}

// execInventoryAt is execInventory below the journal directory descriptor.
func execInventoryAt(journal *os.File, now time.Time) (map[string]guestExecIntent, error) {
	entries, e := journal.ReadDir(guestExecLimit*4 + 1)
	if e != nil && !errors.Is(e, io.EOF) {
		return nil, e
	}
	if len(entries) > guestExecLimit*4 {
		return nil, ErrRecoveryRequired
	}
	intents := map[string]guestExecIntent{}
	for _, entry := range entries {
		parts := strings.Split(entry.Name(), ".")
		if len(parts) != 3 || !operationPattern.MatchString(parts[0]) || parts[2] != "json" || (parts[1] != "intent" && parts[1] != "result" && parts[1] != "expired" && parts[1] != "terminal") {
			return nil, ErrRecoveryRequired
		}
		if parts[1] == "intent" {
			var in guestExecIntent
			if e = execReadAt(journal, entry.Name(), &in); e != nil {
				return nil, e
			}
			if (in.Version != 1 && in.Version != 2) || (in.Version == 1 && in.RequestWindowUnix != 0) || (in.Version == 2 && in.RequestWindowUnix < 1577836800) || in.ExecID != parts[0] || !digestPattern.MatchString(in.CommandSHA256) || !operationPattern.MatchString(in.StartOperationID) || in.StartedAt.IsZero() || !in.RetainUntil.After(in.StartedAt) {
				return nil, ErrRecoveryRequired
			}
			intents[in.ExecID] = in
		}
	}
	if len(intents) > guestExecLimit {
		return nil, ErrRecoveryRequired
	}
	for _, entry := range entries {
		parts := strings.Split(entry.Name(), ".")
		in, ok := intents[parts[0]]
		if !ok {
			return nil, ErrRecoveryRequired
		}
		if parts[1] == "terminal" {
			var terminal guestexec.RetirementEntry
			if e = execReadAt(journal, entry.Name(), &terminal); e != nil || !execTerminalMatches(in, terminal) {
				return nil, ErrRecoveryRequired
			}
			continue
		}
		if parts[1] != "intent" {
			var r guestexec.Result
			if e = execReadAt(journal, entry.Name(), &r); e != nil {
				return nil, e
			}
			if r.Version != 1 || r.ExecID != in.ExecID || r.CommandSHA256 != in.CommandSHA256 || r.CompletedAt.IsZero() || len(r.Stdout)+len(r.Stderr) > guestexec.MaxOutputBytes {
				return nil, ErrRecoveryRequired
			}
		}
	}
	for _, in := range intents {
		if e = preserveExecTerminalAt(journal, in); e != nil {
			return nil, e
		}
		if !now.Before(in.RetainUntil) {
			if _, e = execExpireAt(journal, in); e != nil {
				return nil, e
			}
		}
	}
	return intents, nil
}
func execExpire(dir string, in guestExecIntent) (guestexec.Result, error) {
	journal, e := openExecJournal(dir)
	if e != nil {
		return guestexec.Result{}, e
	}
	defer journal.Close()
	return execExpireAt(journal, in)
}

// execExpireAt is execExpire below the journal directory descriptor.
func execExpireAt(journal *os.File, in guestExecIntent) (guestexec.Result, error) {
	var r guestexec.Result
	expired := in.ExecID + ".expired.json"
	e := execReadAt(journal, expired, &r)
	if os.IsNotExist(e) {
		r = guestexec.Result{Version: 1, ExecID: in.ExecID, CommandSHA256: in.CommandSHA256, Status: "rejected", ErrorCode: "result_expired", StartedAt: in.StartedAt, CompletedAt: in.RetainUntil}
		e = writeExclusiveAt(journal, expired, r)
	}
	if e != nil {
		return r, e
	}
	if r.Version != 1 || r.ExecID != in.ExecID || r.CommandSHA256 != in.CommandSHA256 || r.Status != "rejected" || r.ErrorCode != "result_expired" || !r.StartedAt.Equal(in.StartedAt) || !r.CompletedAt.Equal(in.RetainUntil) || r.ExitCode != nil || r.TimedOut || r.Canceled || r.Truncated || len(r.Stdout)+len(r.Stderr) != 0 {
		return r, ErrRecoveryRequired
	}
	result := in.ExecID + ".result.json"
	if _, e = lstatJournalAt(journal, result); e == nil {
		var old guestexec.Result
		if e = execReadAt(journal, result, &old); e != nil {
			return r, e
		}
		if e = unlinkJournalAt(journal, result); e != nil {
			return r, e
		}
	} else if !os.IsNotExist(e) {
		return r, e
	}
	return r, syncJournalDir(journal)
}
func (m *PersistentManager) Exec(ctx context.Context, c guestexec.Command, g executiongrant.Grant, public string) (guestexec.Result, error) {
	var empty guestexec.Result
	hash, e := c.SHA256()
	if c.Android != nil && (m.p.AndroidBoot == nil || !validAndroidBootProfile(m.p)) {
		return empty, ErrInvalid
	}
	if e != nil {
		return empty, e
	}
	if e = executiongrant.VerifyExecFor(public, g, hash, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, c.ExecID, time.Now().UTC()); e != nil {
		return empty, e
	}
	m.mu.Lock()
	if m.closed || m.ctx.Err() != nil {
		m.mu.Unlock()
		return empty, ErrRecoveryRequired
	}
	if m.execActive != nil {
		select {
		case <-m.execActive.done:
			m.execActive = nil
		default:
			m.mu.Unlock()
			return empty, ErrBusy
		}
	}
	// With a live runtime its existing flock protects the journal. Historical
	// replay temporarily takes the same flock and cannot adopt a running VM.
	var temporary *os.File
	if m.lock == nil {
		temporary, e = persistentProfileLock(m.p)
		if e != nil {
			m.mu.Unlock()
			return empty, e
		}
		defer temporary.Close()
	}
	// The journal is created and opened once, beneath the pinned workspace;
	// its records are read, published and made durable below that
	// descriptor until the result is written (SEC-90).
	journal, e := createTrustedJournalAt(m.p.Workspace, "guest-exec")
	if e != nil {
		m.mu.Unlock()
		return empty, e
	}
	defer journal.Close()
	retirement, e := readExecRetirement(m.p.Workspace)
	if e != nil || (retirement != nil && retirement.Receipt == nil) {
		m.mu.Unlock()
		return empty, ErrRecoveryRequired
	}
	records, e := execInventoryAt(journal, time.Now().UTC())
	if e != nil {
		m.mu.Unlock()
		return empty, e
	}
	if in, ok := records[c.ExecID]; ok {
		if in.CommandSHA256 != hash || in.StartOperationID != c.StartOperationID || !in.RetainUntil.Equal(c.ExpiresAt.Add(guestexec.ResultLifetime)) {
			m.mu.Unlock()
			return empty, ErrProfileConflict
		}
		if !time.Now().Before(in.RetainUntil) {
			r, e := execExpireAt(journal, in)
			m.mu.Unlock()
			return r, e
		}
		var r guestexec.Result
		e = execReadAt(journal, c.ExecID+".result.json", &r)
		if os.IsNotExist(e) {
			r = guestexec.Result{Version: 1, ExecID: c.ExecID, CommandSHA256: hash, Status: "unknown", ErrorCode: "intent_without_result", StartedAt: in.StartedAt, CompletedAt: time.Now().UTC()}
			e = writeExclusiveAt(journal, c.ExecID+".result.json", r)
		}
		if e == nil {
			e = r.ValidateFor(c)
		}
		if e == nil {
			e = syncJournalDir(journal)
		}
		m.mu.Unlock()
		return r, e
	}
	if retirement != nil && c.RequestWindowUnix != 0 && c.RequestWindowUnix <= retirement.Command.RejectThroughUnix {
		m.mu.Unlock()
		return empty, ErrProfileConflict
	}
	if e = c.ValidateAt(time.Now().UTC()); e != nil {
		m.mu.Unlock()
		return empty, e
	}
	if len(records) >= guestExecLimit {
		m.mu.Unlock()
		return empty, ErrBusy
	}
	backend, ok := m.session.(guestExecBackend)
	if !ok || m.active.State != "running" || m.active.OperationID != c.StartOperationID || m.active.CommandSHA256 != c.StartCommandSHA256 || m.lock == nil {
		m.mu.Unlock()
		return empty, ErrProfileConflict
	}
	if _, e = m.inspectLocked(ctx); e != nil {
		m.mu.Unlock()
		return empty, e
	}
	if e = executiongrant.VerifyExecFor(public, g, hash, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, c.ExecID, time.Now().UTC()); e != nil {
		m.mu.Unlock()
		return empty, e
	}
	if e = c.ValidateAt(time.Now().UTC()); e != nil {
		m.mu.Unlock()
		return empty, e
	}
	started := time.Now().UTC()
	in := guestExecIntent{Version: 1, ExecID: c.ExecID, CommandSHA256: hash, StartOperationID: c.StartOperationID, StartedAt: started, RetainUntil: c.ExpiresAt.Add(guestexec.ResultLifetime), RequestWindowUnix: c.RequestWindowUnix}
	if c.RequestWindowUnix != 0 {
		in.Version = 2
	}
	if e = writeExclusiveAt(journal, c.ExecID+".intent.json", in); e != nil {
		m.mu.Unlock()
		return empty, e
	}
	end := started.Add(time.Duration(c.TimeoutMS)*time.Millisecond + 2*time.Second)
	if c.ExpiresAt.Before(end) {
		end = c.ExpiresAt
	}
	if g.Payload.ExpiresAt.Before(end) {
		end = g.Payload.ExpiresAt
	}
	run, cancel := context.WithDeadline(ctx, end)
	stop := context.AfterFunc(m.ctx, cancel)
	activity := &guestExecActivity{c.ExecID, cancel, make(chan struct{})}
	m.execActive = activity
	m.mu.Unlock()
	defer func() { stop(); cancel(); close(activity.done) }()
	uid, gid := uint32(guestexec.GuestUID), uint32(guestexec.GuestGID)
	request := guestprotocol.Request{Version: 1, ID: c.ExecID, Op: "exec", Exec: &guestprotocol.ExecRequest{Argv: append([]string{}, c.Argv...), Env: append([]string{}, c.Env...), Cwd: c.Cwd, UID: &uid, GID: &gid, TimeoutMS: c.TimeoutMS, MaxOutputBytes: c.MaxOutputBytes}}
	if c.Android != nil {
		request.Op = "android_action"
		request.Exec = nil
		request.AndroidAction = c.Android
	}
	var response guestprotocol.Response
	var androidReady guestprotocol.Response
	var runErr error
	if c.Android != nil {
		ready, e := backend.Exec(run, guestprotocol.Request{Version: 1, ID: c.ExecID, Op: "ready"})
		androidReady = ready
		if e != nil || ready.Version != 1 || ready.ID != c.ExecID || ready.Error != "" || !slices.Contains(ready.Capabilities, androidops.Capability) || ready.AndroidProfileSHA256 != m.p.AndroidBoot.GuestProfileSHA256 {
			runErr = ErrRecoveryRequired
		}
		if b := c.Android.Binding; b != nil && (ready.AndroidBootID != b.GuestBootID || ready.PTYAgentEpoch != b.AgentEpoch) {
			runErr = ErrRecoveryRequired
		}
	}
	if runErr == nil {
		response, runErr = backend.Exec(run, request)
	}
	r := guestexec.Result{Version: 1, ExecID: c.ExecID, CommandSHA256: hash, StartedAt: started, CompletedAt: time.Now().UTC(), Status: "unknown", ErrorCode: "transport_lost"}
	if runErr == nil && response.Version == 1 && response.ID == c.ExecID && response.Error == "" && response.Exec != nil {
		v := response.Exec
		r.Status = "completed"
		r.ErrorCode = ""
		r.ExitCode = &v.ExitCode
		r.Stdout = v.Stdout
		r.Stderr = v.Stderr
		r.TimedOut = v.TimedOut
		r.Canceled = v.Canceled
		r.Truncated = v.Truncated
		invalidAndroid := false
		if c.Android != nil && v.ExitCode == 0 {
			decoded, e := androidops.DecodeResult(v.Stdout, *c.Android, c.ExecID)
			invalidAndroid = e != nil || decoded.Binding.GuestBootID != androidReady.AndroidBootID || decoded.Binding.AgentEpoch != androidReady.PTYAgentEpoch || decoded.Binding.ProfileSHA256 != androidReady.AndroidProfileSHA256
		}
		if r.ValidateFor(c) != nil || invalidAndroid {
			r = guestexec.Result{Version: 1, ExecID: c.ExecID, CommandSHA256: hash, StartedAt: started, CompletedAt: time.Now().UTC(), Status: "unknown", ErrorCode: "transport_lost"}
		}
	}
	if r.Status == "completed" && c.RequestWindowUnix != 0 {
		r.RetirementVersion = 1
	}
	if e = writeExclusiveAt(journal, c.ExecID+".result.json", r); e != nil {
		return empty, e
	}
	if e = preserveExecTerminalAt(journal, in); e != nil {
		return empty, e
	}
	return r, nil
}
func (f *PersistentFleet) Exec(ctx context.Context, c guestexec.Command, g executiongrant.Grant, public string) (guestexec.Result, error) {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return guestexec.Result{}, ErrRecoveryRequired
	}
	m, entry, e := f.lookup(c.StartOperationID)
	f.mu.Unlock()
	if e != nil {
		return guestexec.Result{}, e
	}
	if entry.CommandSHA256 != c.StartCommandSHA256 {
		return guestexec.Result{}, ErrProfileConflict
	}
	return m.Exec(ctx, c, g, public)
}

// Called with the lifecycle mutex held. The executor publishes its result and
// closes done without taking that mutex, so cancellation cannot deadlock Stop.
func (m *PersistentManager) cancelGuestExec() error {
	if e := m.cancelFileStream(); e != nil {
		return e
	}
	for _, stream := range m.previews {
		stream.Close()
	}
	m.previews = nil
	if m.desktop != nil {
		m.desktop.Close()
		m.desktop = nil
	}
	if e := m.cancelGuestJobCalls(); e != nil {
		return e
	}
	if m.execActive == nil {
		return nil
	}
	m.execActive.cancel()
	select {
	case <-m.execActive.done:
		m.execActive = nil
		return nil
	case <-time.After(2 * time.Second):
		if m.session != nil {
			_ = m.session.Stop()
		}
		return ErrRecoveryRequired
	}
}
func (m *PersistentManager) guestExecPending() bool {
	if m.execActive == nil {
		return false
	}
	select {
	case <-m.execActive.done:
		m.execActive = nil
		return false
	default:
		return true
	}
}
func (m *PersistentManager) guestExecSweep() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-ticker.C:
			m.mu.Lock()
			if !m.guestExecPending() {
				for _, journal := range []string{"guest-exec", "guest-files"} {
					dir := filepath.Join(m.p.Workspace, journal)
					if _, e := os.Lstat(dir); e == nil {
						var lock *os.File
						if m.lock == nil {
							lock, e = persistentProfileLock(m.p)
						}
						if e == nil {
							if journal == "guest-exec" {
								retirement, stateErr := readExecRetirement(m.p.Workspace)
								if stateErr == nil && (retirement == nil || retirement.Receipt != nil) {
									_, _ = execInventory(dir, time.Now().UTC())
								}
							} else {
								sweep, cancel := context.WithTimeout(m.ctx, 2*time.Second)
								_, _ = fileInventory(sweep, dir, time.Now().UTC())
								cancel()
							}
						}
						if lock != nil {
							lock.Close()
						}
					}
				}
			}
			m.mu.Unlock()
		}
	}
}
