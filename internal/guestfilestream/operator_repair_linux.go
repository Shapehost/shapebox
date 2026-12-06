//go:build linux

package guestfilestream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Repair answers an operator's RepairRequest under the journal lock (see
// RepairRequest). A diagnosis and a dry run change nothing. A repair moves
// only the object its target names, only while the transfer's current fault
// is exactly that repair-kind target, after durable RepairEvidence. A
// refusal is a report, not an error, so the operator sees the current fault.
func (e *Engine) Repair(ctx context.Context, q RepairRequest) (RepairReport, error) {
	if ctx == nil || q.Validate() != nil {
		return RepairReport{}, ErrInvalid
	}
	s, err := e.open(ctx)
	if err != nil {
		return RepairReport{}, err
	}
	defer func() { s.finish() }()
	if q.Target == nil {
		return s.diagnose()
	}
	return s.operatorRepair(q)
}

// fault diagnoses one journal entry read-only, as the capacity check and the
// transfer's own operations would find it: nil when nothing refuses it.
func (s *session) fault(id string) error {
	fd, e := openat(s.journal, id, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if e == unix.ENOENT {
		return nil
	}
	if e == unix.ELOOP || e == unix.ENOTDIR || e == unix.EXDEV || e == unix.ENXIO {
		return &JournalError{"", id, JournalUnknownEntry}
	}
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	if privateDir(fd) != nil {
		return &JournalError{id, "", JournalUnsafeEntry}
	}
	p, e := surveyTransfer(fd, id)
	if e != nil {
		return e
	}
	switch {
	case len(p.torn) > 0:
		return &JournalError{id, p.torn[0].name, JournalTornEntry}
	case len(p.pending) > 0:
		return &JournalError{id, p.pending[0].name, JournalHeldPending}
	case p.orphan:
		return &JournalError{id, "payload", JournalHeldPayload}
	case len(p.finals) == 0 && !p.payload:
		return nil
	}
	if _, e = (&session{transfer: fd, command: *p.command}).status(); e != nil {
		return explain(s.root, id, e)
	}
	hurt, e := damaged(s.root, id)
	if e != nil {
		return e
	}
	if hurt {
		return &JournalError{id, "", JournalDamaged}
	}
	return nil
}

func wireFault(j *JournalError) JournalFault {
	f := JournalFault{TransferID: j.TransferID, Entry: j.Entry, Kind: j.Kind}
	if !idPattern.MatchString(f.TransferID) {
		f.TransferID = ""
	}
	if !ValidRepairEntry(f.Entry) {
		f.Entry = ""
	}
	return f
}

// diagnose lists every fault of the journal, bounded by MaxRepairFaults.
func (s *session) diagnose() (RepairReport, error) {
	out := RepairReport{Version: RepairVersion}
	list, e := entries(s.journal, MaxTransfers)
	if e != nil {
		return out, e
	}
	for _, v := range list {
		if e = s.ctx.Err(); e != nil {
			return out, e
		}
		var err error
		if !idPattern.MatchString(v.Name()) || !v.IsDir() {
			err = &JournalError{"", v.Name(), JournalUnknownEntry}
		} else {
			err = s.fault(v.Name())
		}
		if err == nil {
			continue
		}
		var j *JournalError
		if !errors.As(err, &j) {
			return RepairReport{}, err
		}
		if len(out.Faults) == MaxRepairFaults {
			out.Truncated = true
			break
		}
		out.Faults = append(out.Faults, wireFault(j))
	}
	sort.Slice(out.Faults, func(a, b int) bool {
		x, y := out.Faults[a], out.Faults[b]
		if x.TransferID != y.TransferID {
			return x.TransferID < y.TransferID
		}
		return x.Entry < y.Entry
	})
	return out, nil
}

// matches reports a current fault that is exactly the repair-kind target. A
// target without an entry (the whole transfer) matches any entry.
func matches(err error, t JournalFault) bool {
	var j *JournalError
	if !errors.As(err, &j) || !Repairable(j.Kind) || j.TransferID != t.TransferID || j.Kind != t.Kind {
		return false
	}
	return t.Entry == "" || j.Entry == t.Entry
}

func repairBase(action, rid string) string { return "operator_" + action + "." + rid }

// parseRepairName splits a quarantine name an operator repair writes: its
// evidence (".json"), the evidence scratch (".json.pending") or the moved
// object (no suffix).
func parseRepairName(n string) (action, rid, form string, ok bool) {
	form = "moved"
	if b, cut := strings.CutSuffix(n, ".json.pending"); cut {
		n, form = b, "scratch"
	} else if b, cut := strings.CutSuffix(n, ".json"); cut {
		n, form = b, "evidence"
	}
	head, rid, cut := strings.Cut(n, ".")
	action, cut2 := strings.CutPrefix(head, "operator_")
	if !cut || !cut2 || action != RepairActionEntry && action != RepairActionTransfer || !idPattern.MatchString(rid) {
		return "", "", "", false
	}
	return action, rid, form, true
}

// repairName parses the name of operator repair evidence.
func repairName(n string) (action, rid string, ok bool) {
	action, rid, form, ok := parseRepairName(n)
	return action, rid, ok && form == "evidence"
}

func readRepairEvidence(dir int, rid, action string) (RepairEvidence, error) {
	var out RepairEvidence
	name := repairBase(action, rid) + ".json"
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
	if d.Decode(&out) != nil || d.Decode(&struct{}{}) != io.EOF || !out.valid() || out.RepairID != rid || out.Action != action || out.RecordedAt.IsZero() {
		return out, ErrUncertain
	}
	return out, nil
}

// describe identifies the object at name in dir without following it.
func describe(dir int, name string) (RepairEvidence, error) {
	var r RepairEvidence
	var st unix.Stat_t
	if e := unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW); e != nil {
		return r, e
	}
	r.Mode, r.Device, r.Inode, r.Size = st.Mode, uint64(st.Dev), st.Ino, st.Size
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFREG:
		r.Object = "file"
	case unix.S_IFDIR:
		r.Object, r.Size = "dir", 0
	case unix.S_IFLNK:
		r.Object = "symlink"
	default:
		r.Object = "other"
	}
	if r.Object != "file" || r.Size > MaxFileBytes {
		return r, nil
	}
	fd, e := openat(dir, name, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if e != nil {
		return r, e
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var now unix.Stat_t
	if e = unix.Fstat(fd, &now); e != nil {
		return r, e
	}
	if uint64(now.Dev) != r.Device || now.Ino != r.Inode {
		return r, ErrConflict
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, MaxFileBytes+1))
	if e != nil {
		return r, e
	}
	if n != r.Size {
		return r, ErrConflict
	}
	r.ContentSHA256 = hex.EncodeToString(h.Sum(nil))
	return r, nil
}

func sameObject(a, b RepairEvidence) bool {
	return a.Object == b.Object && a.Mode == b.Mode && a.Size == b.Size && a.Device == b.Device && a.Inode == b.Inode && a.ContentSHA256 == b.ContentSHA256
}

// priorRepair returns the evidence of rid under either action, if any.
func (s *session) priorRepair(id, rid string) (*RepairEvidence, int, error) {
	top, e := openat(s.root, QuarantineDirectory, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if e == unix.ENOENT {
		return nil, -1, nil
	}
	if e != nil {
		return nil, -1, e
	}
	defer unix.Close(top)
	q, e := openat(top, id, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if e == unix.ENOENT {
		return nil, -1, nil
	}
	if e != nil {
		return nil, -1, e
	}
	if privateDir(q) != nil {
		unix.Close(q)
		return nil, -1, &JournalError{id, QuarantineDirectory, JournalUnsafeEntry}
	}
	for _, action := range []string{RepairActionEntry, RepairActionTransfer} {
		r, e := readRepairEvidence(q, rid, action)
		if e == nil {
			return &r, q, nil
		}
		if e != unix.ENOENT {
			unix.Close(q)
			return nil, -1, &JournalError{id, repairBase(action, rid) + ".json", JournalUnreadable}
		}
	}
	unix.Close(q)
	return nil, -1, nil
}

func (s *session) operatorRepair(q RepairRequest) (RepairReport, error) {
	t := *q.Target
	out := RepairReport{Version: RepairVersion}
	refuse := func(reason string, current error) (RepairReport, error) {
		out.Refusal = reason
		var j *JournalError
		if errors.As(current, &j) {
			out.Faults = []JournalFault{wireFault(j)}
		}
		return out, nil
	}
	action := RepairActionEntry
	if t.Entry == "" {
		action = RepairActionTransfer
	}
	moved := repairBase(action, q.RepairID)
	prior, qfd, err := s.priorRepair(t.TransferID, q.RepairID)
	if err != nil {
		return out, err
	}
	if qfd >= 0 {
		defer unix.Close(qfd)
	}
	if prior != nil {
		if prior.TransferID != t.TransferID || prior.Entry != t.Entry || prior.Kind != t.Kind {
			return refuse(RepairIDReused, nil)
		}
		// A retry of a repair that already moved its object reports it.
		if got, e := describe(qfd, moved); e == nil {
			if got.Device != prior.Device || got.Inode != prior.Inode || got.Object != prior.Object {
				return refuse(RepairObjectMoved, nil)
			}
			out.Plan, out.Applied = prior, true
			return out, nil
		} else if e != unix.ENOENT {
			return out, e
		}
	}
	current := s.fault(t.TransferID)
	var j *JournalError
	if current != nil && !errors.As(current, &j) {
		return out, current
	}
	if !matches(current, t) {
		if current == nil {
			var st unix.Stat_t
			if unix.Fstatat(s.journal, t.TransferID, &st, unix.AT_SYMLINK_NOFOLLOW) == unix.ENOENT {
				return refuse(RepairNotFound, nil)
			}
		}
		return refuse(RepairMismatch, current)
	}
	src, name := s.journal, t.TransferID
	if action == RepairActionEntry {
		fd, e := openat(s.journal, t.TransferID, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if e != nil {
			return out, e
		}
		defer unix.Close(fd)
		src, name = fd, t.Entry
	}
	plan, e := describe(src, name)
	if e == unix.ENOENT {
		return refuse(RepairEntryAbsent, current)
	}
	if e != nil {
		return out, e
	}
	plan.Version, plan.RepairID, plan.TransferID, plan.Entry, plan.Kind, plan.Action = RepairVersion, q.RepairID, t.TransferID, t.Entry, t.Kind, action
	if prior != nil {
		if !sameObject(*prior, plan) {
			return refuse(RepairObjectMoved, current)
		}
		plan = *prior
	}
	if q.DryRun {
		plan.RecordedAt = time.Time{}
		out.Plan = &plan
		return out, nil
	}
	if prior == nil {
		r := &recovery{root: s.root, transfer: -1, qfd: -1, id: t.TransferID}
		defer r.close()
		dir, e := r.dir()
		var full *JournalError
		if errors.As(e, &full) && full.Kind == JournalQuarantine {
			return refuse(RepairQuarantined, current)
		}
		if e != nil {
			return out, e
		}
		if e = unix.Unlinkat(dir, moved+".json.pending", 0); e != nil && e != unix.ENOENT {
			return out, e
		}
		list, e := entries(dir, maxQuarantineEntries)
		if e == ErrCapacity || e == nil && len(list) >= maxQuarantineEntries {
			return refuse(RepairQuarantined, current)
		}
		if e != nil {
			return out, e
		}
		plan.RecordedAt = time.Now().UTC()
		b, e := json.Marshal(plan)
		if e != nil {
			return out, e
		}
		if e = writeFile(dir, moved+".json", b); e != nil {
			return out, e
		}
		qfd, e = unix.Dup(dir)
		if e != nil {
			return out, e
		}
		defer unix.Close(qfd)
	}
	if _, e = step("repair:move"); e != nil {
		return out, e
	}
	if e = unix.Renameat2(src, name, qfd, moved, unix.RENAME_NOREPLACE); e != nil {
		return out, e
	}
	if e = unix.Fsync(qfd); e != nil {
		return out, e
	}
	if e = unix.Fsync(src); e != nil {
		return out, e
	}
	out.Plan, out.Applied = &plan, true
	return out, nil
}

// removeTree removes an operator-moved object from the quarantine without
// following links or leaving the filesystem, within depth levels and budget
// entries in all.
func removeTree(parent int, name string, depth int, budget *int) error {
	var st unix.Stat_t
	if e := unix.Fstatat(parent, name, &st, unix.AT_SYMLINK_NOFOLLOW); e != nil {
		if e == unix.ENOENT {
			return nil
		}
		return e
	}
	if *budget--; *budget < 0 {
		return ErrCapacity
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		if e := unix.Unlinkat(parent, name, 0); e != nil && e != unix.ENOENT {
			return e
		}
		return nil
	}
	if depth == 0 {
		return ErrCapacity
	}
	fd, e := openat(parent, name, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	list, e := entries(fd, *budget)
	if e != nil {
		return e
	}
	for _, v := range list {
		if e = removeTree(fd, v.Name(), depth-1, budget); e != nil {
			return e
		}
	}
	if e = unix.Fsync(fd); e != nil {
		return e
	}
	if e = unix.Unlinkat(parent, name, unix.AT_REMOVEDIR); e != nil && e != unix.ENOENT {
		return e
	}
	return nil
}
