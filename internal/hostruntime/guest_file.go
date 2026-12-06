package hostruntime

import (
	"context"
	"errors"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/guestfile"
	"github.com/ccycv/agents-cloud/internal/guestprotocol"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const guestFileLimit = 1024

type guestFileIntent struct {
	Version          int       `json:"version"`
	FileID           string    `json:"file_id"`
	CommandSHA256    string    `json:"command_sha256"`
	StartOperationID string    `json:"start_operation_id"`
	StartedAt        time.Time `json:"started_at"`
	RetainUntil      time.Time `json:"retain_until"`
}

func fileRead(path string, out any) error {
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	return fileDecode(os.NewFile(uintptr(fd), path), out)
}

// fileReadAt is fileRead for the record name below the journal directory
// descriptor (SEC-86).
func fileReadAt(dir *os.File, name string, out any) error {
	file, e := openJournalAt(dir, name, unix.O_RDONLY|unix.O_NONBLOCK)
	if e != nil {
		return e
	}
	return fileDecode(file, out)
}

// fileDecode checks and decodes an opened file record and closes it.
func fileDecode(file *os.File, out any) error {
	defer file.Close()
	var st unix.Stat_t
	if e := unix.Fstat(int(file.Fd()), &st); e != nil {
		return e
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0777 != 0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Size > 65536 {
		return ErrRecoveryRequired
	}
	raw, e := io.ReadAll(io.LimitReader(file, 65537))
	if e != nil {
		return e
	}
	if len(raw) > 65536 || int64(len(raw)) != st.Size {
		return ErrRecoveryRequired
	}
	if e = decode(raw, out); e != nil {
		return ErrRecoveryRequired
	}
	return file.Sync()
}

// fileDirectory creates the guest file journal directory and checks it
// beneath the pinned workspace (createTrustedJournal). The returned path is
// for the journal's writers; its readers reopen it by descriptor
// (openFileJournal).
func fileDirectory(workspace string) (string, error) {
	return createTrustedJournal(workspace, "guest-files")
}

// openFileJournal opens the guest file journal directory that fileDirectory
// returned beneath its pinned workspace (SEC-86).
func openFileJournal(dir string) (*os.File, error) {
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
func fileInventory(ctx context.Context, dir string, now time.Time) (map[string]guestFileIntent, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	journal, e := openFileJournal(dir)
	if e != nil {
		return nil, e
	}
	defer journal.Close()
	return fileInventoryAt(ctx, journal, now)
}

// fileInventoryAt is fileInventory below the journal directory descriptor.
func fileInventoryAt(ctx context.Context, journal *os.File, now time.Time) (map[string]guestFileIntent, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	entries, e := journal.ReadDir(guestFileLimit*3 + 1)
	if e != nil && !errors.Is(e, io.EOF) {
		return nil, e
	}
	if len(entries) > guestFileLimit*3 {
		return nil, ErrRecoveryRequired
	}
	intents := map[string]guestFileIntent{}
	for _, entry := range entries {
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		parts := strings.Split(entry.Name(), ".")
		if len(parts) != 3 || !operationPattern.MatchString(parts[0]) || parts[2] != "json" || (parts[1] != "intent" && parts[1] != "result" && parts[1] != "expired") {
			return nil, ErrRecoveryRequired
		}
		if parts[1] == "intent" {
			var in guestFileIntent
			if e = fileReadAt(journal, entry.Name(), &in); e != nil {
				return nil, e
			}
			if in.Version != 1 || in.FileID != parts[0] || !digestPattern.MatchString(in.CommandSHA256) || !operationPattern.MatchString(in.StartOperationID) || in.StartedAt.IsZero() || !in.RetainUntil.After(in.StartedAt) {
				return nil, ErrRecoveryRequired
			}
			intents[in.FileID] = in
		}
	}
	if len(intents) > guestFileLimit {
		return nil, ErrRecoveryRequired
	}
	for _, entry := range entries {
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		parts := strings.Split(entry.Name(), ".")
		in, ok := intents[parts[0]]
		if !ok {
			return nil, ErrRecoveryRequired
		}
		if (parts[1] == "result" || parts[1] == "expired") && !now.Before(in.RetainUntil) {
			continue
		}
		if parts[1] != "intent" {
			var r guestfile.Result
			if e = fileReadAt(journal, entry.Name(), &r); e != nil {
				return nil, e
			}
			if r.Version != 1 || r.FileID != in.FileID || r.CommandSHA256 != in.CommandSHA256 || r.CompletedAt.IsZero() || len(r.Data) > guestfile.MaxFileBytes {
				return nil, ErrRecoveryRequired
			}
		}
	}
	for _, in := range intents {
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		if !now.Before(in.RetainUntil) {
			if _, e = fileExpireAt(ctx, journal, in, now); e != nil {
				return nil, e
			}
		}
	}
	return intents, nil
}
func fileExpire(ctx context.Context, dir string, in guestFileIntent, now time.Time) (guestfile.Result, error) {
	if e := ctx.Err(); e != nil {
		return guestfile.Result{}, e
	}
	journal, e := openFileJournal(dir)
	if e != nil {
		return guestfile.Result{}, e
	}
	defer journal.Close()
	return fileExpireAt(ctx, journal, in, now)
}

// fileExpireAt is fileExpire below the journal directory descriptor.
func fileExpireAt(ctx context.Context, journal *os.File, in guestFileIntent, now time.Time) (guestfile.Result, error) {
	var r guestfile.Result
	if e := ctx.Err(); e != nil {
		return r, e
	}
	if in.Version != 1 || !operationPattern.MatchString(in.FileID) || !digestPattern.MatchString(in.CommandSHA256) || !operationPattern.MatchString(in.StartOperationID) || in.StartedAt.IsZero() || !in.RetainUntil.After(in.StartedAt) || now.Before(in.RetainUntil) {
		return r, ErrRecoveryRequired
	}
	var durable guestFileIntent
	if e := fileReadAt(journal, in.FileID+".intent.json", &durable); e != nil {
		return r, e
	}
	if durable != in {
		return r, ErrRecoveryRequired
	}
	expired := in.FileID + ".expired.json"
	e := fileReadAt(journal, expired, &r)
	if e != nil && !os.IsNotExist(e) {
		// Only the validated expired intent authorizes repairing this exact
		// private marker. A crash before republication never removes payload.
		if removeErr := fileRemovePrivateAt(ctx, journal, expired); removeErr != nil {
			return r, removeErr
		}
		if syncErr := syncJournalDir(journal); syncErr != nil {
			return r, syncErr
		}
		e = os.ErrNotExist
	}
	if os.IsNotExist(e) {
		r = guestfile.Result{Version: 1, FileID: in.FileID, CommandSHA256: in.CommandSHA256, Status: "rejected", ErrorCode: "result_expired", StartedAt: in.StartedAt, CompletedAt: in.RetainUntil}
		if e = ctx.Err(); e != nil {
			return r, e
		}
		e = writeExclusiveAt(journal, expired, r)
	}
	if e != nil {
		return r, e
	}
	if r.Version != 1 || r.FileID != in.FileID || r.CommandSHA256 != in.CommandSHA256 || r.Status != "rejected" || r.ErrorCode != "result_expired" || !r.StartedAt.Equal(in.StartedAt) || !r.CompletedAt.Equal(in.RetainUntil) || r.Size != 0 || r.ContentSHA256 != "" || len(r.Data) != 0 {
		return r, ErrRecoveryRequired
	}
	if e = ctx.Err(); e != nil {
		return r, e
	}
	// The validated durable intent and expiry tombstone authorize removal of
	// this exact private result inode even if a crashed write left invalid JSON.
	e = fileRemovePrivateAt(ctx, journal, in.FileID+".result.json")
	if e != nil && !os.IsNotExist(e) {
		return r, e
	}
	return r, syncJournalDir(journal)
}
func (m *PersistentManager) File(ctx context.Context, c guestfile.Command, g executiongrant.Grant, public string) (guestfile.Result, error) {
	var empty guestfile.Result
	// Detach caller-owned payload before validation and hashing.
	c.Data = append([]byte(nil), c.Data...)
	hash, e := c.SHA256()
	if e != nil {
		return empty, e
	}
	if e = executiongrant.VerifyFileFor(public, g, hash, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, c.FileID, time.Now().UTC()); e != nil {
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
	journal, e := createTrustedJournalAt(m.p.Workspace, "guest-files")
	if e != nil {
		m.mu.Unlock()
		return empty, e
	}
	defer journal.Close()
	records, e := fileInventoryAt(ctx, journal, time.Now().UTC())
	if e != nil {
		m.mu.Unlock()
		return empty, e
	}
	if in, ok := records[c.FileID]; ok {
		if in.CommandSHA256 != hash || in.StartOperationID != c.StartOperationID || !in.RetainUntil.Equal(c.ExpiresAt.Add(guestfile.ResultLifetime)) {
			m.mu.Unlock()
			return empty, ErrProfileConflict
		}
		if !time.Now().Before(in.RetainUntil) {
			r, e := fileExpireAt(ctx, journal, in, time.Now().UTC())
			m.mu.Unlock()
			return r, e
		}
		var r guestfile.Result
		e = fileReadAt(journal, c.FileID+".result.json", &r)
		if os.IsNotExist(e) {
			r = guestfile.Result{Version: 1, FileID: c.FileID, CommandSHA256: hash, Status: "unknown", ErrorCode: "intent_without_result", StartedAt: in.StartedAt, CompletedAt: time.Now().UTC()}
			e = writeExclusiveAt(journal, c.FileID+".result.json", r)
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
	if e = c.ValidateAt(time.Now().UTC()); e != nil {
		m.mu.Unlock()
		return empty, e
	}
	if len(records) >= guestFileLimit {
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
	if e = executiongrant.VerifyFileFor(public, g, hash, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, c.FileID, time.Now().UTC()); e != nil {
		m.mu.Unlock()
		return empty, e
	}
	if e = c.ValidateAt(time.Now().UTC()); e != nil {
		m.mu.Unlock()
		return empty, e
	}
	started := time.Now().UTC()
	in := guestFileIntent{1, c.FileID, hash, c.StartOperationID, started, c.ExpiresAt.Add(guestfile.ResultLifetime)}
	if e = writeExclusiveAt(journal, c.FileID+".intent.json", in); e != nil {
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
	activity := &guestExecActivity{c.FileID, cancel, make(chan struct{})}
	m.execActive = activity
	m.mu.Unlock()
	defer func() { stop(); cancel(); close(activity.done) }()
	r := guestfile.Result{Version: 1, FileID: c.FileID, CommandSHA256: hash, StartedAt: started, CompletedAt: time.Now().UTC(), Status: "unknown", ErrorCode: "transport_lost"}
	ready, readyErr := backend.Exec(run, guestprotocol.Request{Version: 1, ID: c.FileID, Op: "ready"})
	capable := false
	if readyErr == nil && ready.Version == 1 && ready.ID == c.FileID && ready.Error == "" && ready.Exec == nil && ready.Clock == nil && ready.File == nil {
		for _, capability := range ready.Capabilities {
			if capability == guestfile.Capability {
				capable = true
			}
		}
	}
	if capable && run.Err() == nil {
		response, runErr := backend.Exec(run, guestprotocol.Request{Version: 1, ID: c.FileID, Op: "file", File: &c})
		if runErr == nil && response.Version == 1 && response.ID == c.FileID && response.Error == "" && response.Exec == nil && response.Clock == nil && response.File != nil && response.File.ValidateFor(c) == nil {
			r = *response.File
		}
	} else if readyErr == nil && run.Err() == nil {
		r.Status = "rejected"
		r.ErrorCode = "runtime_unavailable"
	}
	if r.Status != "completed" {
		r.CompletedAt = time.Now().UTC()
	}
	if e = writeExclusiveAt(journal, c.FileID+".result.json", r); e != nil {
		return empty, e
	}
	return r, nil
}
func (f *PersistentFleet) File(ctx context.Context, c guestfile.Command, g executiongrant.Grant, public string) (guestfile.Result, error) {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return guestfile.Result{}, ErrRecoveryRequired
	}
	m, entry, e := f.lookup(c.StartOperationID)
	f.mu.Unlock()
	if e != nil {
		return guestfile.Result{}, e
	}
	if entry.CommandSHA256 != c.StartCommandSHA256 {
		return guestfile.Result{}, ErrProfileConflict
	}
	return m.File(ctx, c, g, public)
}

// fileRemovePrivateAt removes the private record name below the journal
// directory descriptor if it is still the inode it opened.
func fileRemovePrivateAt(ctx context.Context, journal *os.File, name string) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	file, e := openJournalAt(journal, name, unix.O_RDONLY|unix.O_NONBLOCK)
	if e != nil {
		return e
	}
	defer file.Close()
	var before unix.Stat_t
	if e = unix.Fstat(int(file.Fd()), &before); e != nil {
		return e
	}
	if before.Mode&unix.S_IFMT != unix.S_IFREG || before.Mode&0777 != 0600 || before.Uid != uint32(os.Geteuid()) || before.Nlink != 1 {
		return ErrRecoveryRequired
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	current, e := lstatJournalAt(journal, name)
	if e != nil {
		return e
	}
	if current.Dev != before.Dev || current.Ino != before.Ino || current.Mode != before.Mode || current.Uid != before.Uid || current.Nlink != 1 {
		return ErrRecoveryRequired
	}
	return unlinkJournalAt(journal, name)
}
