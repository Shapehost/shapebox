//go:build linux

package guestfilestream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"time"
)

// Engine uses only guest-owned /data-like storage. No caller supplies a path,
// UID or mode. One unresolved transfer holds the entire staging allowance until
// publication or explicit release; completed GET spools also retain that hold.
// An uncertain PUT whose payload has left staging holds only its own transfer
// (BRW-80): it refuses every operation on itself but no longer the allowance.
// A PUT whose publish was definitively refused is not uncertain: it is
// released with a typed failure (BRW-83, see refusePublish).
// Context cancellation interrupts owned stream endpoints and joins their I/O.
// A kernel filesystem operation already in progress may delay that join.
type EpochProvider func(context.Context) (guestBootID, agentEpoch string, err error)
type Engine struct {
	epochs EpochProvider
	root   string
	ctx    context.Context
	cancel context.CancelFunc
	slot   chan struct{}
	once   sync.Once
}
type inode struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}
type diskRecord struct {
	Command    Command     `json:"command"`
	Identity   *inode      `json:"identity,omitempty"`
	Descriptor *Descriptor `json:"descriptor,omitempty"`
	Receipt    *Receipt    `json:"receipt,omitempty"`
}
type session struct {
	e                                  *Engine
	root, journal, workspace, transfer int
	ctx                                context.Context
	finish                             func()
	command                            Command
}

func NewEngine(root string, epochs EpochProvider) (*Engine, error) {
	if epochs == nil || root == "/" || !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return nil, ErrInvalid
	}
	ctx, cancel := context.WithCancel(context.Background())
	e := &Engine{epochs: epochs, root: root, ctx: ctx, cancel: cancel, slot: make(chan struct{}, 1)}
	return e, nil
}
func (e *Engine) Close(ctx context.Context) error {
	e.once.Do(e.cancel)
	select {
	case e.slot <- struct{}{}:
		<-e.slot
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func openat(dir int, name string, flags int, mode uint32) (int, error) {
	return unix.Openat2(dir, name, &unix.OpenHow{Flags: uint64(flags | unix.O_CLOEXEC | unix.O_NOFOLLOW), Mode: uint64(mode), Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV})
}
func privateDir(fd int) error {
	var st unix.Stat_t
	if e := unix.Fstat(fd, &st); e != nil {
		return e
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != uint32(os.Geteuid()) || st.Mode&0777 != 0700 {
		return ErrUncertain
	}
	return nil
}
func statFile(fd int) (inode, int64, error) {
	var st unix.Stat_t
	if e := unix.Fstat(fd, &st); e != nil {
		return inode{}, 0, e
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) || st.Mode&0777 != 0600 || st.Size < 0 || st.Size > MaxFileBytes {
		return inode{}, 0, ErrUncertain
	}
	return inode{uint64(st.Dev), st.Ino}, st.Size, nil
}
func makeDir(parent int, name string, mode uint32) (int, error) {
	if e := unix.Mkdirat(parent, name, mode); e != nil && e != unix.EEXIST {
		return -1, e
	}
	fd, e := openat(parent, name, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if e != nil {
		return -1, e
	}
	var st unix.Stat_t
	if e = unix.Fstat(fd, &st); e != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&0777 != mode {
		unix.Close(fd)
		return -1, ErrUncertain
	}
	if e = unix.Fsync(parent); e != nil {
		unix.Close(fd)
		return -1, e
	}
	return fd, nil
}
func (e *Engine) enter(parent context.Context, c Command) (*session, error) {
	if parent == nil || c.Validate() != nil {
		return nil, ErrInvalid
	}
	s, err := e.open(parent)
	if err != nil {
		return nil, err
	}
	s.command = c
	s.transfer, err = openat(s.journal, c.TransferID, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		s.transfer = -1
		if err != unix.ENOENT {
			s.finish()
			return nil, err
		}
	} else {
		if err = privateDir(s.transfer); err != nil {
			s.finish()
			return nil, err
		}
	}
	return s, nil
}

// open takes the operation slot and the journal lock, with no transfer open.
func (e *Engine) open(parent context.Context) (*session, error) {
	if parent == nil {
		return nil, ErrInvalid
	}
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(e.ctx, cancel)
	select {
	case e.slot <- struct{}{}:
	case <-ctx.Done():
		stop()
		cancel()
		return nil, ctx.Err()
	}
	s := &session{e: e, root: -1, journal: -1, workspace: -1, transfer: -1, ctx: ctx}
	s.finish = func() {
		for _, fd := range []int{s.transfer, s.workspace, s.journal, s.root} {
			if fd >= 0 {
				unix.Close(fd)
			}
		}
		stop()
		cancel()
		<-e.slot
	}
	fail := func(err error) (*session, error) { s.finish(); return nil, err }
	if ctx.Err() != nil || e.ctx.Err() != nil {
		return fail(context.Canceled)
	}
	anchor, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fail(err)
	}
	s.root, err = unix.Openat2(anchor, e.root[1:], &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	unix.Close(anchor)
	if err != nil {
		return fail(err)
	}
	var st unix.Stat_t
	if err = unix.Fstat(s.root, &st); err != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&0022 != 0 {
		return fail(ErrUncertain)
	}
	s.journal, err = makeDir(s.root, ".agents-cloud-file-stream", 0700)
	if err != nil {
		return fail(err)
	}
	for {
		err = unix.Flock(s.journal, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			break
		}
		if err != unix.EWOULDBLOCK {
			return fail(err)
		}
		select {
		case <-ctx.Done():
			return fail(ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
	s.workspace, err = makeDir(s.root, "workspace", 0755)
	if err != nil {
		return fail(err)
	}
	return s, nil
}

// Use the same strict field matching as the wire decoder during both
// recovery and ordinary reads. A later field must never override an earlier
// command, receipt or quarantine decision. Reject top-level null as well.
func decodeJournalObject(raw []byte, dst any) bool {
	raw = bytes.Trim(raw, " \t\n\r")
	return len(raw) != 0 && raw[0] == '{' && jsonv2.Unmarshal(raw, dst, jsonv2.RejectUnknownMembers(true)) == nil
}

func readRecord(fd int, name string) (diskRecord, error) {
	var out diskRecord
	rawfd, e := openat(fd, name, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if e != nil {
		return out, e
	}
	f := os.NewFile(uintptr(rawfd), name)
	defer f.Close()
	_, size, e := statFile(rawfd)
	if e != nil || size > MaxMetadataBytes {
		return out, ErrUncertain
	}
	b, e := io.ReadAll(io.LimitReader(f, MaxMetadataBytes+1))
	if e != nil || int64(len(b)) != size {
		return out, ErrUncertain
	}
	if !decodeJournalObject(b, &out) {
		return out, ErrUncertain
	}
	return out, nil
}
func writeRecord(fd int, name string, r diskRecord) error {
	b, e := json.Marshal(r)
	if e != nil || len(b) > MaxMetadataBytes {
		return ErrInvalid
	}
	return writeFile(fd, name, b)
}

// writeFile publishes b as name through name.pending. A record never takes
// effect before its rename and directory fsync, so on any earlier failure
// (ENOSPC, EIO) the scratch file is removed at once. If that removal fails, or
// the process dies first, the next session's repair classifies the residue.
func writeFile(fd int, name string, b []byte) (err error) {
	if _, err = step(name + ":create"); err != nil {
		return err
	}
	raw, err := openat(fd, name+".pending", unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(raw), name)
	renamed := false
	defer func() {
		f.Close()
		if err == nil || renamed || errors.Is(err, errStop) {
			return
		}
		if _, x := step(name + ":cleanup"); x == nil && unix.Unlinkat(fd, name+".pending", 0) == nil {
			unix.Fsync(fd)
		}
	}()
	keep, err := sizedStep(name+":write", len(b))
	if keep >= 0 && keep < len(b) {
		if _, x := f.Write(b[:keep]); x != nil {
			return x
		}
		if errors.Is(err, errStopZeroed) {
			f.Truncate(int64(len(b)))
		}
		if err == nil {
			err = io.ErrShortWrite
		}
		return err
	}
	if err != nil {
		return err
	}
	if _, err = f.Write(b); err != nil {
		return err
	}
	if _, err = step(name + ":sync"); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if _, err = step(name + ":rename"); err != nil {
		return err
	}
	if err = unix.Renameat2(fd, name+".pending", fd, name, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	renamed = true
	if _, err = step(name + ":dirsync"); err != nil {
		return err
	}
	return unix.Fsync(fd)
}
func (s *session) read(name string) (diskRecord, error) {
	r, e := readRecord(s.transfer, name)
	if e == nil && !reflect.DeepEqual(r.Command, s.command) {
		return r, ErrConflict
	}
	return r, e
}
func (s *session) write(name string, r diskRecord) error {
	if e := s.ctx.Err(); e != nil {
		return e
	}
	r.Command = s.command
	return writeRecord(s.transfer, name, r)
}
func entries(fd int, max int) ([]os.DirEntry, error) {
	dup, e := unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(dup), "inventory")
	defer f.Close()
	v, e := f.ReadDir(max + 1)
	if e != nil && e != io.EOF {
		return nil, e
	}
	if len(v) > max {
		return nil, ErrCapacity
	}
	return v, nil
}

// inspect repairs this transfer's directory (see repair), then reads its
// status and whether a final record of it was quarantined.
func (s *session) inspect(abandon func(*Command) bool) (Status, bool, error) {
	if s.transfer >= 0 {
		if _, e := repair(s.root, s.journal, &s.transfer, s.command.TransferID, abandon); e != nil {
			return Status{Command: s.command, State: "absent"}, false, e
		}
	}
	out, e := s.status()
	if e == nil && out.State == "refused" {
		// Journal replay of a definitive publish refusal (see refusePublish).
		if e = settleRefused(s.transfer, s.command); e == nil {
			out, e = s.status()
		}
	}
	if e == nil && out.State == "absent" {
		// A transfer an operator moved whole to the quarantine never comes
		// back under the same ID (see Engine.Repair).
		m, x := quarantineMarks(s.root, s.command.TransferID)
		if x != nil {
			return out, false, x
		}
		if m.repaired {
			return out, false, &JournalError{s.command.TransferID, "", JournalRepaired}
		}
	}
	if e != nil || out.State == "absent" {
		return out, false, explain(s.root, s.command.TransferID, e)
	}
	hurt, e := damaged(s.root, s.command.TransferID)
	return out, hurt, e
}

// journalOr keeps a JournalError and replaces any other error with fallback.
func journalOr(err, fallback error) error {
	var j *JournalError
	if errors.As(err, &j) {
		return err
	}
	return fallback
}
func (s *session) refuseDamaged() error {
	return &JournalError{s.command.TransferID, "", JournalDamaged}
}
func (s *session) status() (Status, error) {
	out := Status{Command: s.command, State: "absent"}
	if s.transfer < 0 {
		return out, nil
	}
	list, e := entries(s.transfer, 10)
	if e != nil {
		return out, e
	}
	allowed := map[string]bool{"intent.json": true, "allocated.json": true, "prepared.json": true, "commit.json": true, "committed.json": true, "refused.json": true, "release.json": true, "released.json": true, "payload": true}
	records := map[string]diskRecord{}
	payload := false
	for _, v := range list {
		if !allowed[v.Name()] || v.Type()&os.ModeSymlink != 0 {
			return out, ErrUncertain
		}
		if v.Name() == "payload" {
			payload = true
			continue
		}
		r, e := s.read(v.Name())
		if e != nil {
			return out, e
		}
		records[v.Name()] = r
	}
	intent, ok := records["intent.json"]
	if !ok || intent.Identity != nil || intent.Descriptor != nil || intent.Receipt != nil {
		return out, ErrUncertain
	}
	out.State = "intent"
	allocated, hasAllocated := records["allocated.json"]
	if hasAllocated {
		if allocated.Identity == nil || allocated.Identity.Inode == 0 || allocated.Descriptor != nil || allocated.Receipt != nil {
			return out, ErrUncertain
		}
		out.State = "allocated"
	}
	prepared, hasPrepared := records["prepared.json"]
	if hasPrepared {
		if !hasAllocated || prepared.Descriptor == nil || !prepared.Descriptor.ValidFor(s.command) || prepared.Identity != nil || prepared.Receipt != nil {
			return out, ErrUncertain
		}
		out.State = "prepared"
		out.Descriptor = prepared.Descriptor
	}
	commit, hasCommit := records["commit.json"]
	if hasCommit {
		if s.command.Action != ActionPut || !hasPrepared || commit.Identity == nil || *commit.Identity != *allocated.Identity || commit.Descriptor == nil || *commit.Descriptor != *prepared.Descriptor || commit.Receipt != nil {
			return out, ErrUncertain
		}
		out.State = "uncertain"
	}
	committed, hasCommitted := records["committed.json"]
	if hasCommitted {
		if committed.Identity != nil || !hasCommit || committed.Receipt == nil || !committed.Receipt.ValidFor(s.command) || committed.Receipt.State != "committed" || committed.Descriptor == nil || *committed.Descriptor != *prepared.Descriptor {
			return out, ErrUncertain
		}
		h, _ := prepared.Descriptor.SHA256()
		if committed.Receipt.DescriptorSHA256 != h {
			return out, ErrUncertain
		}
		out.State = "committed"
		out.Receipt = committed.Receipt
	}
	// refused.json records a definitive publish refusal (see refusePublish).
	// "refused" is internal: inspect and holds settle it before any caller
	// sees the transfer, which then reads as released with the failure.
	refused, hasRefused := records["refused.json"]
	if hasRefused {
		if !hasCommit || hasCommitted || refused.Identity == nil || *refused.Identity != *allocated.Identity || refused.Descriptor == nil || *refused.Descriptor != *prepared.Descriptor || refused.Receipt == nil || !refused.Receipt.ValidFor(s.command) || refused.Receipt.State != "released" || refused.Receipt.Failure != FailureTargetExists {
			return out, ErrUncertain
		}
		h, _ := prepared.Descriptor.SHA256()
		if refused.Receipt.DescriptorSHA256 != h {
			return out, ErrUncertain
		}
		out.State = "refused"
	}
	release, hasRelease := records["release.json"]
	if hasRelease {
		if hasCommit && !hasCommitted || hasRefused || release.Identity != nil || release.Descriptor != nil || release.Receipt != nil {
			return out, ErrUncertain
		}
		out.State = "releasing"
	}
	released, hasReleased := records["released.json"]
	if hasReleased {
		if released.Identity != nil || !hasRelease && !hasRefused || released.Receipt == nil || !released.Receipt.ValidFor(s.command) || released.Receipt.State != "released" {
			return out, ErrUncertain
		}
		// Only a refused publish releases with a failure, and with exactly
		// the receipt its refusal recorded.
		if hasRefused != (released.Receipt.Failure != "") || hasRefused && *released.Receipt != *refused.Receipt {
			return out, ErrUncertain
		}
		if hasPrepared {
			h, _ := prepared.Descriptor.SHA256()
			if released.Descriptor == nil || *released.Descriptor != *prepared.Descriptor || released.Receipt.DescriptorSHA256 != h {
				return out, ErrUncertain
			}
		} else if released.Descriptor != nil || released.Receipt.DescriptorSHA256 != "" {
			return out, ErrUncertain
		}
		out.State = "released"
		out.Receipt = released.Receipt
	}
	if payload && !hasAllocated || payload && (hasCommitted || hasReleased) || hasAllocated && !payload && !hasCommit && !hasRelease {
		return out, ErrUncertain
	}
	if payload {
		if e := matchName(s.transfer, "payload", *allocated.Identity); e != nil {
			return out, ErrUncertain
		}
	}
	return out, nil
}
func (s *session) fresh() error {
	now := time.Now()
	if !s.command.ExpiresAt.After(now) {
		return ErrInvalid
	}
	remaining := s.command.ExpiresAt.Sub(now)
	if remaining > MaxLifetime {
		remaining = MaxLifetime
	}
	ctx, cancel := context.WithDeadline(s.ctx, now.Add(remaining))
	prior := s.finish
	s.finish = func() { cancel(); prior() }
	s.ctx = ctx
	return s.checkEpoch()
}
func (s *session) checkEpoch() error {
	boot, epoch, e := s.e.epochs(s.ctx)
	if e != nil {
		return e
	}
	if boot != s.command.GuestBootID || epoch != s.command.AgentEpoch {
		return ErrConflict
	}
	return s.ctx.Err()
}
func descriptor(c Command, size int64, sha string) Descriptor {
	h, _ := c.SHA256()
	return Descriptor{Version, c.TransferID, h, size, sha}
}
func receipt(c Command, d *Descriptor, state string) Receipt {
	h, _ := c.SHA256()
	dh := ""
	if d != nil {
		dh, _ = d.SHA256()
	}
	return Receipt{Version, c.TransferID, h, dh, state, time.Now().UTC(), ""}
}
func (s *session) capacity() error {
	list, e := entries(s.journal, MaxTransfers)
	if e != nil {
		return e
	}
	if len(list) >= MaxTransfers {
		return ErrCapacity
	}
	for _, v := range list {
		if !idPattern.MatchString(v.Name()) || !v.IsDir() {
			return &JournalError{"", v.Name(), JournalUnknownEntry}
		}
		fd, e := openat(s.journal, v.Name(), unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if e != nil {
			return e
		}
		if e = privateDir(fd); e != nil {
			unix.Close(fd)
			return &JournalError{v.Name(), "", JournalUnsafeEntry}
		}
		held, e := s.holds(fd, v.Name())
		if e != nil {
			return e
		}
		if held {
			return ErrCapacity
		}
	}
	return nil
}

// holds reports whether another transfer, open on fd (which holds closes),
// keeps the staging allowance. Its provably incomplete entries are
// quarantined first; anything it still holds keeps the allowance, except an
// uncertain PUT whose payload has left staging (see unstaged).
func (s *session) holds(fd int, id string) (bool, error) {
	defer func() {
		if fd >= 0 {
			unix.Close(fd)
		}
	}()
	removed, e := repair(s.root, s.journal, &fd, id, never)
	if e != nil {
		var j *JournalError
		if errors.As(e, &j) && j.Held() {
			return !unstaged(s.root, fd, id), nil
		}
		return false, e
	}
	if removed {
		return false, nil
	}
	intent, e := readRecord(fd, "intent.json")
	if e != nil || intent.Command.Validate() != nil || intent.Command.TransferID != id {
		return false, &JournalError{id, "intent.json", JournalUnreadable}
	}
	state, e := (&session{transfer: fd, command: intent.Command}).status()
	if e != nil {
		e = explain(s.root, id, e)
		var j *JournalError
		if errors.As(e, &j) && j.Kind == JournalInconsistent && j.Entry == "commit.json" && unstaged(s.root, fd, id) {
			return false, nil
		}
		return false, e
	}
	switch state.State {
	case "released", "committed":
		return false, nil
	case "refused":
		// Journal replay: finish the settle of a definitive refusal. A
		// settle that cannot finish is typed like any other refusal.
		if e = settleRefused(fd, intent.Command); e != nil {
			return false, explain(s.root, id, e)
		}
		return false, nil
	case "uncertain":
		return !unstaged(s.root, fd, id), nil
	}
	return true, nil
}

// unstaged reports a PUT whose commit was attempted (commit.json is in the
// journal, or left it) and whose payload is no longer in the transfer: its
// bytes have left staging, published or not, so it holds only itself (owner
// decision 2026-12-05, BRW-80). Any doubt keeps the allowance.
func unstaged(root, fd int, id string) bool {
	if fd < 0 {
		return false
	}
	var st unix.Stat_t
	if unix.Fstatat(fd, "payload", &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
		return false
	}
	if e := unix.Fstatat(fd, "commit.json", &st, unix.AT_SYMLINK_NOFOLLOW); e != unix.ENOENT {
		r, x := readRecord(fd, "commit.json")
		return e == nil && x == nil && r.Command.Action == ActionPut && r.Command.TransferID == id && r.Identity != nil && r.Descriptor != nil
	}
	m, e := quarantineMarks(root, id)
	return e == nil && m.commit
}
func (s *session) allocate() (*os.File, inode, error) {
	if _, e := step("allocate:create"); e != nil {
		return nil, inode{}, e
	}
	fd, e := openat(s.transfer, "payload", unix.O_RDWR|unix.O_CREAT|unix.O_EXCL, 0600)
	if e != nil {
		return nil, inode{}, e
	}
	f := os.NewFile(uintptr(fd), "payload")
	identity, _, e := statFile(fd)
	if e == nil {
		e = s.write("allocated.json", diskRecord{Identity: &identity})
	}
	if e != nil {
		f.Close()
		// No allocated record names this payload: remove it now (repair
		// handles it if this fails or the process dies first).
		var st unix.Stat_t
		if !errors.Is(e, errStop) && unix.Fstatat(s.transfer, "allocated.json", &st, unix.AT_SYMLINK_NOFOLLOW) == unix.ENOENT && unix.Unlinkat(s.transfer, "payload", 0) == nil {
			unix.Fsync(s.transfer)
		}
		return nil, inode{}, e
	}
	return f, identity, nil
}
func (s *session) payload() (*os.File, inode, error) {
	r, e := s.read("allocated.json")
	if e != nil || r.Identity == nil {
		return nil, inode{}, ErrUncertain
	}
	fd, e := openat(s.transfer, "payload", unix.O_RDWR|unix.O_NONBLOCK, 0)
	if e != nil {
		return nil, inode{}, e
	}
	f := os.NewFile(uintptr(fd), "payload")
	identity, _, e := statFile(fd)
	if e != nil || identity != *r.Identity {
		f.Close()
		return nil, inode{}, ErrUncertain
	}
	return f, identity, nil
}

// Prepare returns an expected descriptor for PUT (not proof of received bytes).
// GET captures a private spool first. Its source metadata recheck is best-effort,
// not an atomic filesystem or application snapshot.
func (e *Engine) Prepare(ctx context.Context, c Command) (Descriptor, error) {
	s, err := e.enter(ctx, c)
	if err != nil {
		return Descriptor{}, err
	}
	defer func() { s.finish() }()
	status, hurt, err := s.inspect(never)
	if err != nil {
		return Descriptor{}, err
	}
	if status.State != "absent" {
		if hurt {
			return Descriptor{}, s.refuseDamaged()
		}
		if status.Descriptor != nil && (status.State == "prepared" || status.State == "committed") {
			return *status.Descriptor, nil
		}
		if status.State == "intent" && c.Action == ActionPut {
			return descriptor(c, c.Size, c.ContentSHA256), nil
		}
		return Descriptor{}, ErrUncertain
	}
	if err = s.fresh(); err != nil {
		return Descriptor{}, err
	}
	if err = s.capacity(); err != nil {
		return Descriptor{}, err
	}
	if _, err = step("prepare:mkdir"); err != nil {
		return Descriptor{}, err
	}
	s.transfer, err = makeDir(s.journal, c.TransferID, 0700)
	if err != nil {
		s.transfer = -1
		return Descriptor{}, err
	}
	if err = s.write("intent.json", diskRecord{}); err != nil {
		// Without an intent the directory never held a transfer.
		var st unix.Stat_t
		if !errors.Is(err, errStop) && unix.Fstatat(s.transfer, "intent.json", &st, unix.AT_SYMLINK_NOFOLLOW) == unix.ENOENT && unix.Unlinkat(s.journal, c.TransferID, unix.AT_REMOVEDIR) == nil {
			unix.Fsync(s.journal)
		}
		return Descriptor{}, err
	}
	if c.Action == ActionPut {
		return descriptor(c, c.Size, c.ContentSHA256), nil
	}
	fd, err := openat(s.workspace, c.Name, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return Descriptor{}, err
	}
	source := os.NewFile(uintptr(fd), "source")
	defer source.Close()
	var before unix.Stat_t
	if err = unix.Fstat(fd, &before); err != nil {
		return Descriptor{}, err
	}
	if before.Mode&unix.S_IFMT != unix.S_IFREG || before.Nlink != 1 || before.Size < 0 || before.Size > c.MaxBytes {
		return Descriptor{}, ErrInvalid
	}
	spool, _, err := s.allocate()
	if err != nil {
		return Descriptor{}, err
	}
	defer spool.Close()
	size, sha, err := copyHashed(s.ctx, spool, source, c.MaxBytes)
	if err != nil {
		return Descriptor{}, err
	}
	var after unix.Stat_t
	if err = unix.Fstat(fd, &after); err != nil {
		return Descriptor{}, err
	}
	if before.Dev != after.Dev || before.Ino != after.Ino || before.Size != after.Size || before.Mtim != after.Mtim || before.Ctim != after.Ctim || after.Nlink != 1 {
		return Descriptor{}, ErrConflict
	}
	if err = spool.Sync(); err != nil {
		return Descriptor{}, err
	}
	d := descriptor(c, size, sha)
	if err = s.checkEpoch(); err != nil {
		return Descriptor{}, err
	}
	if err = s.write("prepared.json", diskRecord{Descriptor: &d}); err != nil {
		return Descriptor{}, err
	}
	return d, nil
}
func copyHashed(ctx context.Context, dst io.Writer, src io.Reader, max int64) (int64, string, error) {
	h := sha256.New()
	buf := make([]byte, MaxChunkBytes)
	var total int64
	for {
		if e := ctx.Err(); e != nil {
			return 0, "", e
		}
		want := int64(len(buf))
		if max-total+1 < want {
			want = max - total + 1
		}
		n, e := src.Read(buf[:int(want)])
		if n < 0 || n > int(want) {
			return 0, "", ErrInvalid
		}
		if n > 0 {
			total += int64(n)
			if total > max {
				return 0, "", ErrInvalid
			}
			if _, x := h.Write(buf[:n]); x != nil {
				return 0, "", x
			}
			if x := writeAll(dst, buf[:n]); x != nil {
				return 0, "", x
			}
		}
		if e == io.EOF {
			break
		}
		if e != nil {
			return 0, "", e
		}
		if n == 0 {
			return 0, "", io.ErrNoProgress
		}
	}
	return total, hex.EncodeToString(h.Sum(nil)), nil
}

// Write owns the source until it closes. Even a complete digest does not
// prove that the endpoint finalized successfully. Leave an interrupted PUT
// allocated for explicit release instead of recording a prepared descriptor.
// A fresh upload requires a new transfer ID after release. Publication
// still requires a separate Commit with the prepared descriptor.
func (e *Engine) Write(ctx context.Context, c Command, src io.ReadCloser) (Descriptor, error) {
	if src == nil {
		return Descriptor{}, ErrInvalid
	}
	finish := sync.OnceValue(src.Close)
	defer finish()
	s, err := e.enter(ctx, c)
	if err != nil {
		return Descriptor{}, err
	}
	defer func() { s.finish() }()

	if c.Action != ActionPut {
		return Descriptor{}, ErrInvalid
	}
	status, hurt, err := s.inspect(never)
	if err != nil {
		return Descriptor{}, journalOr(err, ErrUncertain)
	}
	if hurt {
		return Descriptor{}, s.refuseDamaged()
	}
	if status.State != "intent" {
		return Descriptor{}, ErrUncertain
	}
	if err = s.fresh(); err != nil {
		return Descriptor{}, err
	}
	defer interrupt(s.ctx, finish)()
	spool, _, err := s.allocate()
	if err != nil {
		return Descriptor{}, err
	}
	defer spool.Close()
	size, sha, err := copyHashed(s.ctx, spool, src, c.Size)
	if err != nil {
		return Descriptor{}, err
	}
	d := descriptor(c, size, sha)
	if !d.ValidFor(c) {
		return Descriptor{}, ErrInvalid
	}
	if err = finish(); err != nil {
		return Descriptor{}, err
	}
	if err = spool.Sync(); err != nil {
		return Descriptor{}, err
	}
	if err = s.checkEpoch(); err != nil {
		return Descriptor{}, err
	}
	if err = s.write("prepared.json", diskRecord{Descriptor: &d}); err != nil {
		return Descriptor{}, err
	}
	return d, nil
}
func (e *Engine) Lookup(ctx context.Context, c Command) (Status, error) {
	s, err := e.enter(ctx, c)
	if err != nil {
		return Status{}, err
	}
	defer func() { s.finish() }()
	status, _, err := s.inspect(never)
	return status, err
}
func (e *Engine) Commit(ctx context.Context, c Command, d Descriptor) (Receipt, error) {
	s, err := e.enter(ctx, c)
	if err != nil {
		return Receipt{}, err
	}
	defer func() { s.finish() }()
	if c.Action != ActionPut || !d.ValidFor(c) {
		return Receipt{}, ErrInvalid
	}
	status, hurt, err := s.inspect(never)
	if err != nil {
		return Receipt{}, err
	}
	if hurt {
		return Receipt{}, s.refuseDamaged()
	}
	if status.State == "committed" && status.Receipt != nil && status.Descriptor != nil && *status.Descriptor == d {
		return *status.Receipt, nil
	}
	if status.State == "released" && status.Receipt != nil && status.Receipt.Failure == FailureTargetExists && status.Descriptor != nil && *status.Descriptor == d {
		return *status.Receipt, ErrTargetExists
	}
	if status.State != "prepared" || status.Descriptor == nil || *status.Descriptor != d {
		return Receipt{}, ErrUncertain
	}
	if err = s.fresh(); err != nil {
		return Receipt{}, err
	}
	f, identity, err := s.payload()
	if err != nil {
		return Receipt{}, err
	}
	defer f.Close()
	size, sha, err := copyHashed(s.ctx, io.Discard, f, c.Size)
	if err != nil || size != d.Size || sha != d.ContentSHA256 {
		return Receipt{}, ErrUncertain
	}
	if err = f.Sync(); err != nil {
		return Receipt{}, err
	}
	if err = s.checkEpoch(); err != nil {
		return Receipt{}, err
	}
	if err = s.write("commit.json", diskRecord{Identity: &identity, Descriptor: &d}); err != nil {
		return Receipt{}, err
	}
	if err = s.ctx.Err(); err != nil {
		return Receipt{}, err
	}
	if err = matchName(s.transfer, "payload", identity); err != nil {
		return Receipt{}, err
	}
	if _, err = step("commit:publish"); err != nil {
		return Receipt{}, err
	}
	if err = unix.Renameat2(s.transfer, "payload", s.workspace, c.Name, unix.RENAME_NOREPLACE); err != nil {
		if err == unix.EEXIST {
			return s.refusePublish(identity, d)
		}
		return Receipt{}, err
	}
	if err = matchName(s.workspace, c.Name, identity); err != nil {
		return Receipt{}, ErrUncertain
	}
	if unix.Fsync(s.workspace) != nil || unix.Fsync(s.transfer) != nil {
		return Receipt{}, ErrUncertain
	}
	r := receipt(c, &d, "committed")
	if err = s.write("committed.json", diskRecord{Descriptor: &d, Receipt: &r}); err != nil {
		return Receipt{}, ErrUncertain
	}
	return r, nil
}

// refusePublish settles a PUT whose publish definitively did not happen
// (BRW-83). It is called only when renameat2(RENAME_NOREPLACE) of the staged
// payload to its workspace name returned EEXIST. Why that is definitive:
//
//   - The workspace is untouched. With RENAME_NOREPLACE the kernel looks up
//     the new name under the locked directories and fails with EEXIST when it
//     names anything (file, directory, symlink, FIFO, socket, dangling link),
//     before vfs_rename, the only step that changes a directory
//     (do_renameat2 in fs/namei.c). A filesystem that checks the flag itself
//     does so before it changes anything too. NOREPLACE never unlinks a target,
//     and the last component is never followed, so no other path is affected.
//   - The payload did not move. matchName below requires that the staging
//     name still opens the very inode commit.json recorded, a regular 0600
//     file with exactly one link. An inode with one link has one name, so it
//     is in staging and not in the workspace, whatever the errno claimed.
//
// Both hold, so nothing was published and no workspace entry changed. Every
// other failure (EIO, ENOSPC, EDQUOT, ENOENT for a vanished payload, a
// context end, a crash before refused.json is durable) is not proved and
// stays uncertain, holding the machine as before.
//
// The decision is journaled first: refused.json (the payload identity, the
// descriptor and the final released receipt with Failure target_exists). Its
// write ignores the context, since the refusal already happened. Then
// settleRefused removes the payload and writes released.json with that
// receipt. A crash after refused.json is durable is finished by the next
// session that reads the transfer (inspect, or the capacity check of any
// Prepare), so the machine's allowance is freed on replay.
func (s *session) refusePublish(identity inode, d Descriptor) (Receipt, error) {
	if matchName(s.transfer, "payload", identity) != nil {
		return Receipt{}, ErrUncertain
	}
	r := receipt(s.command, &d, "released")
	r.Failure = FailureTargetExists
	if writeRecord(s.transfer, "refused.json", diskRecord{Command: s.command, Identity: &identity, Descriptor: &d, Receipt: &r}) != nil {
		return Receipt{}, ErrUncertain
	}
	if settleRefused(s.transfer, s.command) != nil {
		return Receipt{}, ErrUncertain
	}
	return r, ErrTargetExists
}

// settleRefused finishes a durable publish refusal (see refusePublish): it
// removes the staged payload, if it is still the recorded inode, and records
// released.json with the refusal's receipt. Each step can be repeated, so a
// crash anywhere is finished by the next call. The caller has validated the
// record chain (status state "refused").
func settleRefused(transfer int, c Command) error {
	refused, e := readRecord(transfer, "refused.json")
	if e != nil || !reflect.DeepEqual(refused.Command, c) || refused.Identity == nil || refused.Descriptor == nil || refused.Receipt == nil {
		return ErrUncertain
	}
	switch e = matchName(transfer, "payload", *refused.Identity); e {
	case nil:
		if _, e = step("refused:unlink"); e != nil {
			return e
		}
		if e = unix.Unlinkat(transfer, "payload", 0); e != nil {
			return e
		}
		if e = unix.Fsync(transfer); e != nil {
			return e
		}
	case unix.ENOENT:
	default:
		return ErrUncertain
	}
	return writeRecord(transfer, "released.json", diskRecord{Command: c, Descriptor: refused.Descriptor, Receipt: refused.Receipt})
}
func matchName(dir int, name string, want inode) error {
	fd, e := openat(dir, name, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	got, _, e := statFile(fd)
	if e != nil || got != want {
		return ErrUncertain
	}
	return nil
}
func (e *Engine) Read(ctx context.Context, c Command, d Descriptor, dst io.WriteCloser) (Receipt, error) {
	if dst == nil {
		return Receipt{}, ErrInvalid
	}
	finish := sync.OnceValue(dst.Close)
	defer finish()
	s, err := e.enter(ctx, c)
	if err != nil {
		return Receipt{}, err
	}
	defer func() { s.finish() }()

	if c.Action != ActionGet || !d.ValidFor(c) {
		return Receipt{}, ErrInvalid
	}
	status, hurt, err := s.inspect(never)
	if err != nil {
		return Receipt{}, journalOr(err, ErrUncertain)
	}
	if hurt {
		return Receipt{}, s.refuseDamaged()
	}
	if status.State != "prepared" || status.Descriptor == nil || *status.Descriptor != d {
		return Receipt{}, ErrUncertain
	}
	if err = s.fresh(); err != nil {
		return Receipt{}, err
	}
	defer interrupt(s.ctx, finish)()
	f, _, err := s.payload()
	if err != nil {
		return Receipt{}, err
	}
	defer f.Close()
	size, sha, err := copyHashed(s.ctx, dst, f, d.Size)
	if err != nil || size != d.Size || sha != d.ContentSHA256 {
		return Receipt{}, ErrUncertain
	}
	if err = finish(); err != nil {
		return Receipt{}, ErrUncertain
	}
	if err = s.checkEpoch(); err != nil {
		return Receipt{}, err
	}
	return receipt(c, &d, "streamed"), nil
}
func (e *Engine) Release(ctx context.Context, c Command) (Receipt, error) {
	s, err := e.enter(ctx, c)
	if err != nil {
		return Receipt{}, err
	}
	defer func() { s.finish() }()
	// Release abandons the transfer: entries that never took effect are moved
	// aside, but only for the exact command the journal holds.
	status, _, err := s.inspect(func(on *Command) bool { return on != nil && reflect.DeepEqual(*on, c) })
	if err != nil {
		return Receipt{}, err
	}
	if status.State == "released" && status.Receipt != nil {
		return *status.Receipt, nil
	}
	if status.State == "absent" || status.State == "uncertain" {
		return Receipt{}, ErrUncertain
	}
	if _, err = s.read("release.json"); err == unix.ENOENT {
		if err = s.write("release.json", diskRecord{}); err != nil {
			return Receipt{}, err
		}
	} else if err != nil {
		return Receipt{}, err
	}
	allocated, x := s.read("allocated.json")
	if x == nil {
		if allocated.Identity == nil {
			return Receipt{}, ErrUncertain
		}
		if err = matchName(s.transfer, "payload", *allocated.Identity); err == nil {
			if _, err = step("release:unlink"); err != nil {
				return Receipt{}, err
			}
			if err = unix.Unlinkat(s.transfer, "payload", 0); err != nil {
				return Receipt{}, err
			}
			if err = unix.Fsync(s.transfer); err != nil {
				return Receipt{}, err
			}
		} else if err != unix.ENOENT {
			return Receipt{}, err
		}
	} else if x != unix.ENOENT {
		return Receipt{}, x
	} else {
		if _, err = readRecord(s.transfer, "payload"); err != unix.ENOENT {
			return Receipt{}, ErrUncertain
		}
	}
	r := receipt(c, status.Descriptor, "released")
	if err = s.write("released.json", diskRecord{Descriptor: status.Descriptor, Receipt: &r}); err != nil {
		return Receipt{}, err
	}
	return r, nil
}

// Sweep releases expired spool ownership only after the command's retention
// deadline. An ambiguous commit or replaced inode remains held for recovery.
// A transfer directory without a readable intent is repaired instead (see
// repair): never-effective entries are moved aside once no command or an
// expired one claims them. Then it prunes the quarantine (see
// pruneQuarantine). One transfer's failure does not stop the others; Sweep
// returns every failure joined.
func (e *Engine) Sweep(ctx context.Context, now time.Time) error {
	if ctx == nil || now.IsZero() {
		return ErrInvalid
	}
	// Discover only bounded metadata through anchored descriptors. Release takes
	// its own exclusive operation/flock, revalidating exact command and inode.
	select {
	case e.slot <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	found, failures, err := e.expiredCommands(ctx, now)
	<-e.slot
	if err != nil {
		return err
	}
	for _, x := range found {
		if err = ctx.Err(); err != nil {
			return err
		}
		if x.command != nil {
			_, err = e.Release(ctx, *x.command)
		} else {
			err = e.sweepRepair(ctx, x.id, now)
		}
		if err != nil {
			failures = append(failures, err)
		}
	}
	if err = e.pruneQuarantine(ctx, now); err != nil {
		failures = append(failures, err)
	}
	return errors.Join(failures...)
}

type sweepItem struct {
	id      string
	command *Command
}

func (e *Engine) sweepRepair(ctx context.Context, id string, now time.Time) error {
	s, err := e.open(ctx)
	if err != nil {
		return err
	}
	defer func() { s.finish() }()
	s.transfer, err = openat(s.journal, id, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		s.transfer = -1
		if err == unix.ENOENT {
			return nil
		}
		return err
	}
	if err = privateDir(s.transfer); err != nil {
		return err
	}
	_, err = repair(s.root, s.journal, &s.transfer, id, func(c *Command) bool { return c != nil && !now.Before(c.ExpiresAt.Add(Retention)) })
	var j *JournalError
	if errors.As(err, &j) && j.Held() {
		return nil
	}
	return err
}
func (e *Engine) expiredCommands(ctx context.Context, now time.Time) ([]sweepItem, []error, error) {
	if e.ctx.Err() != nil {
		return nil, nil, context.Canceled
	}
	anchor, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	defer unix.Close(anchor)
	root, err := unix.Openat2(anchor, e.root[1:], &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return nil, nil, err
	}
	defer unix.Close(root)
	var st unix.Stat_t
	if err = unix.Fstat(root, &st); err != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&0022 != 0 {
		return nil, nil, ErrUncertain
	}
	journal, err := openat(root, ".agents-cloud-file-stream", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err == unix.ENOENT {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	defer unix.Close(journal)
	if err = privateDir(journal); err != nil {
		return nil, nil, err
	}
	list, err := entries(journal, MaxTransfers)
	if err != nil {
		return nil, nil, err
	}
	found := []sweepItem{}
	var failures []error
	for _, v := range list {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		if !idPattern.MatchString(v.Name()) || !v.IsDir() {
			failures = append(failures, &JournalError{"", v.Name(), JournalUnknownEntry})
			continue
		}
		fd, err := openat(journal, v.Name(), unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		if err = privateDir(fd); err != nil {
			unix.Close(fd)
			failures = append(failures, err)
			continue
		}
		r, err := readRecord(fd, "intent.json")
		unix.Close(fd)
		if err != nil {
			found = append(found, sweepItem{id: v.Name()})
			continue
		}
		if r.Command.Validate() != nil || r.Command.TransferID != v.Name() {
			failures = append(failures, &JournalError{v.Name(), "intent.json", JournalForeignRecord})
			continue
		}
		if !now.Before(r.Command.ExpiresAt.Add(Retention)) {
			found = append(found, sweepItem{id: v.Name(), command: &r.Command})
		}
	}
	return found, failures, nil
}

// interrupt joins cancellation before releasing the session. Both paths use
// the same sync.OnceValue so Close runs once and its result is preserved.
func interrupt(ctx context.Context, finish func() error) func() {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(done); finish() })
	return func() {
		finish()
		if !stop() {
			<-done
		}
	}
}
