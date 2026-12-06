//go:build linux

package guestfilestream

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"reflect"
	"sort"
	"strings"
	"time"
)

// QuarantineDirectory sits beside the journal, not inside it, so an older
// engine that lists the journal never sees it.
const QuarantineDirectory = ".agents-cloud-file-stream-quarantine"
const maxTransferEntries = 16
const maxQuarantineEntries = 32

var recordNames = map[string]bool{"intent.json": true, "allocated.json": true, "prepared.json": true, "commit.json": true, "committed.json": true, "refused.json": true, "release.json": true, "released.json": true}

type entryClass int

const (
	entryComplete entryClass = iota
	entryTorn
)

type journalEntry struct {
	name, base string
	pending    bool
	class      entryClass
	raw        []byte
	record     diskRecord
}

// tornPrefix reports bytes that a failed or interrupted write of a record can
// leave: nothing, or a strict prefix of a JSON object followed only by NUL
// bytes (a size extended before its data reached the disk). A complete JSON
// value, or bytes that are not a valid prefix, are not torn.
func tornPrefix(b []byte) bool {
	t := bytes.TrimRight(b, "\x00")
	if len(t) == 0 {
		return true
	}
	if t[0] != '{' {
		return false
	}
	var v any
	return json.NewDecoder(bytes.NewReader(t)).Decode(&v) == io.ErrUnexpectedEOF
}

// classify reads one record entry without trusting it. It returns a
// JournalError for an entry that is neither complete nor provably torn, and
// the raw error for an I/O failure.
func classify(dir int, id, name string) (journalEntry, error) {
	out := journalEntry{name: name}
	out.base, out.pending = strings.CutSuffix(name, ".pending")
	fd, e := openat(dir, name, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if e == unix.ELOOP || e == unix.ENXIO || e == unix.EXDEV {
		return out, &JournalError{id, name, JournalUnsafeEntry}
	}
	if e != nil {
		return out, e
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	_, size, e := statFile(fd)
	if e != nil {
		return out, &JournalError{id, name, JournalUnsafeEntry}
	}
	if size > MaxMetadataBytes {
		return out, &JournalError{id, name, JournalUnreadable}
	}
	b, e := io.ReadAll(io.LimitReader(f, MaxMetadataBytes+1))
	if e != nil {
		return out, e
	}
	if int64(len(b)) != size {
		return out, &JournalError{id, name, JournalUnreadable}
	}
	out.raw = b
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&out.record) == nil && d.Decode(&struct{}{}) == io.EOF {
		out.class = entryComplete
		return out, nil
	}
	if tornPrefix(b) {
		out.class = entryTorn
		return out, nil
	}
	return out, &JournalError{id, name, JournalUnreadable}
}

type recovery struct {
	root, transfer, qfd int
	id                  string
}

func (r *recovery) close() {
	if r.qfd >= 0 {
		unix.Close(r.qfd)
	}
}
func (r *recovery) dir() (int, error) {
	if r.qfd >= 0 {
		return r.qfd, nil
	}
	top, e := makeDir(r.root, QuarantineDirectory, 0700)
	if e != nil {
		return -1, e
	}
	defer unix.Close(top)
	fd, e := openat(top, r.id, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if e == nil {
		if privateDir(fd) != nil {
			unix.Close(fd)
			return -1, &JournalError{r.id, QuarantineDirectory, JournalUnsafeEntry}
		}
		r.qfd = fd
		return fd, nil
	}
	if e != unix.ENOENT {
		return -1, e
	}
	list, e := entries(top, MaxTransfers)
	if e == ErrCapacity || e == nil && len(list) >= MaxTransfers {
		return -1, &JournalError{r.id, QuarantineDirectory, JournalQuarantine}
	}
	if e != nil {
		return -1, e
	}
	if r.qfd, e = makeDir(top, r.id, 0700); e != nil {
		r.qfd = -1
		return -1, e
	}
	return r.qfd, nil
}

// evidence durably records what is about to leave the journal and returns the
// quarantine name for it. A record left by an interrupted earlier attempt for
// the same entry and bytes is reused.
func (r *recovery) evidence(kind, entry string, size int64, sum string) (string, error) {
	q, e := r.dir()
	if e != nil {
		return "", e
	}
	base := quarantineName(kind, entry, sum)
	want := RecoveryEvidence{Version: 1, TransferID: r.id, Entry: entry, Kind: kind, Size: size, ContentSHA256: sum}
	if b, e := readEvidence(q, base+".json"); e == nil {
		b.RecordedAt = time.Time{}
		if b != want {
			return "", &JournalError{r.id, entry, JournalQuarantine}
		}
		return base, nil
	} else if e != unix.ENOENT {
		return "", e
	}
	if e = unix.Unlinkat(q, base+".json.pending", 0); e != nil && e != unix.ENOENT {
		return "", e
	}
	list, e := entries(q, maxQuarantineEntries)
	if e == ErrCapacity || e == nil && len(list) >= maxQuarantineEntries {
		return "", &JournalError{r.id, entry, JournalQuarantine}
	}
	if e != nil {
		return "", e
	}
	want.RecordedAt = time.Now().UTC()
	b, e := json.Marshal(want)
	if e != nil {
		return "", e
	}
	if e = writeFile(q, base+".json", b); e != nil {
		return "", e
	}
	return base, nil
}

// quarantineName is the quarantine name of the evidence (plus ".json") and
// of the moved entry for kind, entry and the entry's digest.
func quarantineName(kind, entry, sum string) string {
	if entry == "" {
		entry = "transfer"
	}
	return kind + "." + entry + "." + sum[:16]
}
func readEvidence(dir int, name string) (RecoveryEvidence, error) {
	var out RecoveryEvidence
	fd, e := openat(dir, name, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if e != nil {
		return out, e
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	if _, size, e := statFile(fd); e != nil || size > MaxMetadataBytes {
		return out, ErrUncertain
	}
	b, e := io.ReadAll(io.LimitReader(f, MaxMetadataBytes+1))
	if e != nil {
		return out, e
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&out) != nil || d.Decode(&struct{}{}) != io.EOF || !out.valid() {
		return out, ErrUncertain
	}
	return out, nil
}

// move quarantines one record entry after its evidence is durable.
func (r *recovery) move(kind string, x journalEntry) error {
	sum := sha256.Sum256(x.raw)
	base, e := r.evidence(kind, x.name, int64(len(x.raw)), hex.EncodeToString(sum[:]))
	if e != nil {
		return e
	}
	if _, e = step("quarantine:move"); e != nil {
		return e
	}
	e = unix.Renameat2(r.transfer, x.name, r.qfd, base, unix.RENAME_NOREPLACE)
	if e == unix.EEXIST {
		// The same bytes were quarantined before; the evidence names them.
		e = unix.Unlinkat(r.transfer, x.name, 0)
	}
	if e != nil {
		return e
	}
	if e = unix.Fsync(r.qfd); e != nil {
		return e
	}
	return unix.Fsync(r.transfer)
}

// dropPayload removes a payload no allocated record names. Its bytes were
// never acknowledged, so the evidence keeps only size and digest.
func (r *recovery) dropPayload() error {
	fd, e := openat(r.transfer, "payload", unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if e != nil {
		return &JournalError{r.id, "payload", JournalUnsafeEntry}
	}
	f := os.NewFile(uintptr(fd), "payload")
	defer f.Close()
	if _, _, e = statFile(fd); e != nil {
		return &JournalError{r.id, "payload", JournalUnsafeEntry}
	}
	h := sha256.New()
	size, e := io.Copy(h, io.LimitReader(f, MaxFileBytes))
	if e != nil {
		return e
	}
	if _, e = r.evidence(RecoveryOrphanPayload, "payload", size, hex.EncodeToString(h.Sum(nil))); e != nil {
		return e
	}
	if _, e = step("quarantine:unlink"); e != nil {
		return e
	}
	if e = unix.Unlinkat(r.transfer, "payload", 0); e != nil {
		return e
	}
	return unix.Fsync(r.transfer)
}

// survey is the read-only classification of one transfer directory that
// repair acts on.
type survey struct {
	torn, pending   []journalEntry
	finals          map[string]diskRecord
	payload, orphan bool
	command         *Command
}

// surveyTransfer classifies every entry of the transfer directory open on
// transfer, changing nothing. It returns a repair-kind JournalError for an
// entry the engine never writes, before any mutation is decided.
func surveyTransfer(transfer int, id string) (*survey, error) {
	list, e := entries(transfer, maxTransferEntries)
	if e == ErrCapacity {
		return nil, &JournalError{id, "", JournalUnknownEntry}
	}
	if e != nil {
		return nil, e
	}
	p := &survey{finals: map[string]diskRecord{}}
	for _, v := range list {
		if v.Name() == "payload" {
			p.payload = true
			continue
		}
		base, _ := strings.CutSuffix(v.Name(), ".pending")
		if !recordNames[base] {
			return nil, &JournalError{id, v.Name(), JournalUnknownEntry}
		}
		x, e := classify(transfer, id, v.Name())
		if e != nil {
			return nil, e
		}
		switch {
		case x.class == entryTorn:
			p.torn = append(p.torn, x)
		case x.pending:
			p.pending = append(p.pending, x)
		default:
			p.finals[x.base] = x.record
		}
	}
	if r, ok := p.finals["intent.json"]; ok {
		p.command = &r.Command
	} else {
		for _, x := range p.pending {
			if x.base == "intent.json" {
				p.command = &x.record.Command
			}
		}
	}
	command := p.command
	if command != nil && (command.Validate() != nil || command.TransferID != id) {
		return nil, &JournalError{id, "intent.json", JournalForeignRecord}
	}
	// In name order, so that a fault names the same entry every time.
	finals := make([]string, 0, len(p.finals))
	for name := range p.finals {
		finals = append(finals, name)
	}
	sort.Strings(finals)
	for _, name := range finals {
		r := p.finals[name]
		if command == nil {
			return nil, &JournalError{id, name, JournalMissingIntent}
		}
		if !reflect.DeepEqual(r.Command, *command) {
			return nil, &JournalError{id, name, JournalForeignRecord}
		}
	}
	for _, x := range p.pending {
		if command == nil {
			return nil, &JournalError{id, x.name, JournalMissingIntent}
		}
		if !reflect.DeepEqual(x.record.Command, *command) {
			return nil, &JournalError{id, x.name, JournalForeignRecord}
		}
	}
	_, allocated := p.finals["allocated.json"]
	p.orphan = p.payload && !allocated
	if p.orphan && command == nil {
		return nil, &JournalError{id, "payload", JournalMissingIntent}
	}
	if p.orphan && len(p.finals) > 1 {
		return nil, &JournalError{id, "payload", JournalInconsistent}
	}
	return p, nil
}

// repair runs under the journal lock with *transfer open on the transfer
// directory id. It changes nothing unless every entry is classified (see
// surveyTransfer). It quarantines provably incomplete entries in every case.
// Never-effective entries (complete ".pending" records, an unrecorded
// payload) are moved aside only when abandon accepts the transfer's command;
// otherwise repair returns a held JournalError. An empty directory is removed
// and *transfer set to -1.
func repair(root, journal int, transfer *int, id string, abandon func(*Command) bool) (removed bool, err error) {
	p, e := surveyTransfer(*transfer, id)
	if e != nil {
		return false, e
	}
	r := &recovery{root: root, transfer: *transfer, qfd: -1, id: id}
	defer r.close()
	for _, x := range p.torn {
		kind := RecoveryTornRecord
		if x.pending {
			kind = RecoveryTornPending
		}
		if e = r.move(kind, x); e != nil {
			return false, e
		}
	}
	// A transfer whose publish was definitively refused (refused.json is
	// final, see refusePublish) only ever writes released.json next, with
	// the receipt refused.json holds. A released.json.pending of it never
	// took effect and settleRefused writes it again, so it is moved aside
	// even for a live transfer (BRW-83).
	if _, ok := p.finals["refused.json"]; ok {
		kept := p.pending[:0]
		for _, x := range p.pending {
			if x.base != "released.json" {
				kept = append(kept, x)
				continue
			}
			if e = r.move(RecoveryAbandonedPending, x); e != nil {
				return false, e
			}
		}
		p.pending = kept
	}
	if len(p.pending) > 0 || p.orphan {
		if !abandon(p.command) {
			if len(p.pending) > 0 {
				return false, &JournalError{id, p.pending[0].name, JournalHeldPending}
			}
			return false, &JournalError{id, "payload", JournalHeldPayload}
		}
		for _, x := range p.pending {
			if e = r.move(RecoveryAbandonedPending, x); e != nil {
				return false, e
			}
		}
		if p.orphan {
			if e = r.dropPayload(); e != nil {
				return false, e
			}
		}
	}
	if len(p.finals) > 0 || p.payload && !p.orphan {
		return false, nil
	}
	empty := sha256.Sum256(nil)
	if _, e = r.evidence(RecoveryEmptyTransfer, "", 0, hex.EncodeToString(empty[:])); e != nil {
		return false, e
	}
	if _, e = step("quarantine:rmdir"); e != nil {
		return false, e
	}
	if e = unix.Unlinkat(journal, id, unix.AT_REMOVEDIR); e != nil {
		return false, e
	}
	unix.Close(*transfer)
	*transfer = -1
	return true, unix.Fsync(journal)
}

// damaged reports a transfer whose journal lost a final record (or its
// payload) to the quarantine. Such a transfer may be looked up and released,
// never advanced.
func damaged(root int, id string) (bool, error) {
	m, e := quarantineMarks(root, id)
	return m.hurt, e
}

// explain types an untyped refusal of a transfer's status. When its
// commit.json left the journal (quarantined as torn, or moved by an
// operator) and the payload is gone from the transfer, the publish may have
// happened: JournalInconsistent names commit.json. Any other untyped refusal
// is a record chain the engine never writes: JournalInconsistent names the
// transfer. Either way the transfer stays held, transfer and file, until a
// reviewed operator repair (Engine.Repair).
func explain(root int, id string, err error) error {
	var j *JournalError
	if err == nil || errors.As(err, &j) || !errors.Is(err, ErrUncertain) {
		return err
	}
	if m, e := quarantineMarks(root, id); e == nil && m.commit {
		return &JournalError{id, "commit.json", JournalInconsistent}
	}
	return &JournalError{id, "", JournalInconsistent}
}

// marks is what a transfer's quarantine says about it: hurt when a final
// record or the payload left the journal, commit when that record was
// commit.json, repaired when an operator moved the whole transfer.
type marks struct{ hurt, commit, repaired bool }

func quarantineMarks(root int, id string) (marks, error) {
	var m marks
	top, e := openat(root, QuarantineDirectory, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if e == unix.ENOENT {
		return m, nil
	}
	if e != nil {
		return m, e
	}
	defer unix.Close(top)
	fd, e := openat(top, id, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if e == unix.ENOENT {
		return m, nil
	}
	if e != nil {
		return m, e
	}
	defer unix.Close(fd)
	list, e := entries(fd, 2*maxQuarantineEntries)
	if e != nil {
		m.hurt = true
		return m, e
	}
	for _, v := range list {
		n := v.Name()
		if strings.HasPrefix(n, RecoveryTornRecord+".") {
			m.hurt = true
			m.commit = m.commit || strings.HasPrefix(n, RecoveryTornRecord+".commit.json.")
			continue
		}
		action, rid, ok := repairName(n)
		if !ok {
			continue
		}
		if action == RepairActionTransfer {
			m.repaired = true
			continue
		}
		// An operator entry move: decide from its evidence, and treat
		// evidence that cannot be read as a lost record.
		r, e := readRepairEvidence(fd, rid, action)
		if e != nil {
			m.hurt = true
			continue
		}
		// A ".pending" record never took effect, and an unknown entry was
		// never part of the transfer: neither damages it.
		if r.Entry == "payload" || recordNames[r.Entry] {
			m.hurt = true
			m.commit = m.commit || r.Entry == "commit.json"
		}
	}
	return m, nil
}

func never(*Command) bool { return false }

var errStop = errors.New("guest file stream step stopped")

// errStopZeroed is a crash after the file size grew but before its data
// reached the disk: the kept prefix is followed by NUL bytes.
var errStopZeroed = fmt.Errorf("%w with a zero tail", errStop)

// fault is a test seam and nil in production. It may fail a named mutation
// step. errStop models a crash: the operation ends with no cleanup. keep >= 0
// on a ":write" step (size is the record length) writes only that many
// bytes first.
var fault func(step string, size int) (keep int, err error)

func step(name string) (int, error) { return sizedStep(name, 0) }
func sizedStep(name string, size int) (int, error) {
	if fault == nil {
		return -1, nil
	}
	return fault(name, size)
}
