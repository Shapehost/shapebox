//go:build linux

package guestfilestream

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

var shortDigestPattern = regexp.MustCompile(`^[a-f0-9]{16}$`)

// An operator-moved transfer is removed within these bounds; a larger tree
// stays in the quarantine and is reported (quarantine_full).
const maxRepairDepth = 8
const maxRepairTree = 4096

// pruneQuarantine removes the recovery evidence of finished transfers once all
// of it is older than QuarantineRetention. A transfer is finished when the
// journal no longer holds it or holds it as released. The evidence of any
// other transfer (live, committed, uncertain or unreadable) is kept however
// old, because it may still explain that transfer's state. A transfer's
// quarantine is removed only when every entry is the engine's own: valid
// evidence for that transfer under its own name, the entry it moved (same
// size and digest), or the scratch file of an interrupted evidence write.
// An operator repair's object (any type) goes with its evidence when its
// device and inode still match; a moved directory is removed beneath the
// quarantine without following links, within maxRepairDepth and
// maxRepairTree.
// Anything else keeps the whole transfer and is reported as a repair-kind
// JournalError; the other transfers are still pruned. Moved entries go before
// their evidence, so a crash never leaves an entry without its evidence.
func (e *Engine) pruneQuarantine(ctx context.Context, now time.Time) error {
	s, err := e.open(ctx)
	if err != nil {
		return err
	}
	defer func() { s.finish() }()
	top, err := openat(s.root, QuarantineDirectory, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err == unix.ENOENT {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(top)
	if privateDir(top) != nil {
		return &JournalError{"", QuarantineDirectory, JournalUnsafeEntry}
	}
	list, err := entries(top, MaxTransfers)
	if err == ErrCapacity {
		return &JournalError{"", QuarantineDirectory, JournalQuarantine}
	}
	if err != nil {
		return err
	}
	var failures []error
	for _, v := range list {
		if err = s.ctx.Err(); err != nil {
			return err
		}
		id := v.Name()
		if !idPattern.MatchString(id) || !v.IsDir() {
			failures = append(failures, &JournalError{"", id, JournalUnknownEntry})
			continue
		}
		if !s.finished(id) {
			continue
		}
		if err = pruneTransfer(top, id, now); err != nil {
			if errors.Is(err, errStop) {
				return err
			}
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

// finished reports a transfer the journal no longer holds, or holds as
// released. Any doubt keeps its evidence.
func (s *session) finished(id string) bool {
	fd, e := openat(s.journal, id, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if e == unix.ENOENT {
		return true
	}
	if e != nil {
		return false
	}
	defer unix.Close(fd)
	if privateDir(fd) != nil {
		return false
	}
	intent, e := readRecord(fd, "intent.json")
	if e != nil || intent.Command.Validate() != nil || intent.Command.TransferID != id {
		return false
	}
	st, e := (&session{transfer: fd, command: intent.Command}).status()
	return e == nil && st.State == "released"
}

// pruneTransfer removes the quarantine of one finished transfer when all its
// evidence has aged and every entry is accounted for.
func pruneTransfer(top int, id string, now time.Time) error {
	q, e := openat(top, id, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if e != nil {
		return e
	}
	defer unix.Close(q)
	if privateDir(q) != nil {
		return &JournalError{id, "", JournalUnsafeEntry}
	}
	list, e := entries(q, 2*maxQuarantineEntries)
	if e == ErrCapacity {
		return &JournalError{id, "", JournalQuarantine}
	}
	if e != nil {
		return e
	}
	evidence := map[string]RecoveryEvidence{}
	repairs := map[string]RepairEvidence{}
	var records, scratch, moved, operator []string
	young := false
	for _, v := range list {
		n := v.Name()
		if action, rid, form, ok := parseRepairName(n); ok {
			switch form {
			case "moved":
				// An operator repair moved this object whatever its type.
				operator = append(operator, n)
				continue
			case "scratch":
				if !v.Type().IsRegular() {
					return &JournalError{id, n, JournalUnsafeEntry}
				}
				scratch = append(scratch, n)
				continue
			}
			if !v.Type().IsRegular() {
				return &JournalError{id, n, JournalUnsafeEntry}
			}
			r, e := readRepairEvidence(q, rid, action)
			if e != nil {
				return &JournalError{id, n, JournalUnreadable}
			}
			if r.TransferID != id {
				return &JournalError{id, n, JournalForeignRecord}
			}
			if now.Before(r.RecordedAt.Add(QuarantineRetention)) {
				young = true
			}
			repairs[repairBase(action, rid)] = r
			records = append(records, n)
			continue
		}
		if !v.Type().IsRegular() {
			return &JournalError{id, n, JournalUnsafeEntry}
		}
		if base, ok := strings.CutSuffix(n, ".json.pending"); ok {
			if !quarantineBase(base) {
				return &JournalError{id, n, JournalUnknownEntry}
			}
			scratch = append(scratch, n)
			continue
		}
		base, ok := strings.CutSuffix(n, ".json")
		if !ok {
			moved = append(moved, n)
			continue
		}
		if !quarantineBase(base) {
			return &JournalError{id, n, JournalUnknownEntry}
		}
		r, e := readEvidence(q, n)
		if e != nil {
			return &JournalError{id, n, JournalUnreadable}
		}
		if r.TransferID != id || quarantineName(r.Kind, r.Entry, r.ContentSHA256) != base {
			return &JournalError{id, n, JournalForeignRecord}
		}
		if !engineEvidence(r) {
			return &JournalError{id, n, JournalUnknownEntry}
		}
		if now.Before(r.RecordedAt.Add(QuarantineRetention)) {
			young = true
		}
		evidence[base] = r
		records = append(records, n)
	}
	if young {
		return nil
	}
	for _, n := range moved {
		r, ok := evidence[n]
		if !ok || r.Kind != RecoveryTornPending && r.Kind != RecoveryTornRecord && r.Kind != RecoveryAbandonedPending {
			return &JournalError{id, n, JournalUnknownEntry}
		}
		if !movedMatches(q, n, r) {
			return &JournalError{id, n, JournalUnreadable}
		}
	}
	for _, n := range operator {
		r, ok := repairs[n]
		if !ok {
			return &JournalError{id, n, JournalUnknownEntry}
		}
		if got, e := describe(q, n); e != nil || got.Device != r.Device || got.Inode != r.Inode || got.Object != r.Object {
			return &JournalError{id, n, JournalUnknownEntry}
		}
	}
	for _, n := range operator {
		if _, e = step("prune:unlink"); e != nil {
			return e
		}
		budget := maxRepairTree
		if e = removeTree(q, n, maxRepairDepth, &budget); e != nil {
			if e == ErrCapacity {
				return &JournalError{id, n, JournalQuarantine}
			}
			return e
		}
	}
	for _, list := range [][]string{moved, scratch, records} {
		for _, n := range list {
			if _, e = step("prune:unlink"); e != nil {
				return e
			}
			if e = unix.Unlinkat(q, n, 0); e != nil && e != unix.ENOENT {
				return e
			}
		}
		if e = unix.Fsync(q); e != nil {
			return e
		}
	}
	if _, e = step("prune:rmdir"); e != nil {
		return e
	}
	if e = unix.Unlinkat(top, id, unix.AT_REMOVEDIR); e != nil {
		return e
	}
	return unix.Fsync(top)
}

// quarantineBase reports a name quarantineName can produce for an entry
// recovery handles under that kind.
func quarantineBase(base string) bool {
	kind, rest, ok := strings.Cut(base, ".")
	i := strings.LastIndexByte(rest, '.')
	if !ok || i < 0 || !shortDigestPattern.MatchString(rest[i+1:]) {
		return false
	}
	return engineLabel(kind, rest[:i])
}

// engineLabel reports an entry label recovery writes for kind: a ".pending"
// record for torn_pending and abandoned_pending, a final record for
// torn_record, the payload for orphan_payload and "transfer" for
// empty_transfer.
func engineLabel(kind, label string) bool {
	record, pending := strings.CutSuffix(label, ".pending")
	switch kind {
	case RecoveryTornPending, RecoveryAbandonedPending:
		return pending && recordNames[record]
	case RecoveryTornRecord:
		return !pending && recordNames[label]
	case RecoveryOrphanPayload:
		return label == "payload"
	case RecoveryEmptyTransfer:
		return label == "transfer"
	}
	return false
}

// engineEvidence reports evidence exactly as recovery writes it: a moved
// record fits the metadata limit, and an empty transfer has no entry name and
// the empty digest.
func engineEvidence(r RecoveryEvidence) bool {
	if r.Kind == RecoveryEmptyTransfer {
		empty := sha256.Sum256(nil)
		return r.Entry == "" && r.Size == 0 && r.ContentSHA256 == hex.EncodeToString(empty[:])
	}
	if !engineLabel(r.Kind, r.Entry) {
		return false
	}
	return r.Kind == RecoveryOrphanPayload || r.Size <= MaxMetadataBytes
}

// movedMatches reports a moved entry with the size and digest its evidence
// records.
func movedMatches(q int, name string, r RecoveryEvidence) bool {
	fd, e := openat(q, name, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if e != nil {
		return false
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	if _, size, e := statFile(fd); e != nil || size != r.Size || size > MaxMetadataBytes {
		return false
	}
	h := sha256.New()
	if n, e := io.Copy(h, io.LimitReader(f, MaxMetadataBytes+1)); e != nil || n != r.Size {
		return false
	}
	return hex.EncodeToString(h.Sum(nil)) == r.ContentSHA256
}
