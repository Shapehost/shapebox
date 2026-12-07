package checkpoint

import (
	"context"
	"crypto/sha256"
	"encoding"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// CKP-10 slice S2 (docs/design/checkpoint-damaged-recovery.md §2.1, rv988):
// bounded incremental hashing for the damage diagnosis.
//
// A diagnosis hashes every publication object and the source owner's disk
// pair in full under the lifecycle lock, and must answer inside its 30 s
// probe or fence window. Profile disks of tens of GiB cannot be hashed in one
// window. Instead of a longer window (which would hold the owner's lifecycle
// lock and the node's delivery lock for minutes), each call hashes until a
// budget derived from its deadline, then keeps the partial SHA-256 state in
// this helper process's memory and fails the diagnosis as incomplete. The
// next call (the node asks again after its 60 s spacing) resumes from the
// saved offset. The lock is held only for one bounded call at a time.
//
// The saved state is bound to the file's full identity: device, inode, size,
// mode, owner, group, link count, mtime and ctime. A write, truncate, chmod,
// chown, link or rename-over changes at least one of them, and ctime cannot
// be set from user space, so a resumed or reused digest describes the same
// bytes. Only files whose ctime is at least damageHashMinAge old when the
// hash starts are saved: a later write then always gets a later ctime, even
// with the kernel's coarse timestamp clock. Entries expire after
// damageHashTTL and the table is bounded; the state is never written to
// disk, so a helper restart starts over. The bytes a cold restart (S3) boots
// are re-hashed from their own pinned descriptor regardless (§2.3).

// ErrDamageHashIncomplete reports that a diagnosis ran out of its time
// budget before every object was hashed. The progress is kept for the next
// call; nothing was decided.
var ErrDamageHashIncomplete = errors.New("checkpoint damage hash incomplete")

const (
	damageHashEntries = 64
	damageHashTTL     = time.Hour
	// damageHashMargin is left before the caller's deadline for the rest of
	// the diagnosis, its re-check and the answer.
	damageHashMargin = 5 * time.Second
	damageHashChunk  = 1 << 20
)

// damageHashMinAge and damageHashClock are variables only so tests can
// avoid sleeping and place the budget deterministically.
var (
	damageHashMinAge = time.Second
	damageHashClock  = time.Now
)

type damageHashKey struct {
	dev, ino, nlink     uint64
	size                int64
	mode, uid, gid      uint32
	mtimeSec, mtimeNsec int64
	ctimeSec, ctimeNsec int64
}

func damageHashKeyOf(st *unix.Stat_t) damageHashKey {
	return damageHashKey{dev: uint64(st.Dev), ino: uint64(st.Ino), nlink: uint64(st.Nlink), size: st.Size, mode: uint32(st.Mode), uid: st.Uid, gid: st.Gid, mtimeSec: int64(st.Mtim.Sec), mtimeNsec: int64(st.Mtim.Nsec), ctimeSec: int64(st.Ctim.Sec), ctimeNsec: int64(st.Ctim.Nsec)}
}

type damageHashEntry struct {
	offset int64
	state  []byte
	digest string
	saved  time.Time
}

var damageHashes = struct {
	sync.Mutex
	m map[damageHashKey]damageHashEntry
}{m: map[damageHashKey]damageHashEntry{}}

func damageHashLoad(k damageHashKey, now time.Time) (damageHashEntry, bool) {
	damageHashes.Lock()
	defer damageHashes.Unlock()
	e, ok := damageHashes.m[k]
	if ok && now.Sub(e.saved) >= damageHashTTL {
		delete(damageHashes.m, k)
		return e, false
	}
	return e, ok
}

func damageHashStore(k damageHashKey, e damageHashEntry) {
	damageHashes.Lock()
	defer damageHashes.Unlock()
	for old, v := range damageHashes.m {
		if e.saved.Sub(v.saved) >= damageHashTTL {
			delete(damageHashes.m, old)
		}
	}
	if _, ok := damageHashes.m[k]; !ok && len(damageHashes.m) >= damageHashEntries {
		var oldest damageHashKey
		first := true
		for old, v := range damageHashes.m {
			if first || v.saved.Before(damageHashes.m[oldest].saved) {
				oldest, first = old, false
			}
		}
		delete(damageHashes.m, oldest)
	}
	damageHashes.m[k] = e
}

func damageHashForget(k damageHashKey) {
	damageHashes.Lock()
	defer damageHashes.Unlock()
	delete(damageHashes.m, k)
}

// sameDamageHashIdentity reports whether fd still has exactly the identity k.
func sameDamageHashIdentity(fd int, k damageHashKey) bool {
	var st unix.Stat_t
	return unix.Fstat(fd, &st) == nil && damageHashKeyOf(&st) == k
}

// DamageHashFile hashes the regular file f, whose fstat before the read is
// st, from offset 0 to EOF. It returns the hex SHA-256 and the number of
// bytes read. With a deadline on ctx it stops damageHashMargin before it,
// keeps its progress (only for an old enough, unchanged identity) and
// returns ErrDamageHashIncomplete; a later call for the same identity
// resumes there, and a completed digest is reused while the identity holds.
// A read error is returned as is. The caller still compares the identity
// after the read, as every diagnosis does.
func DamageHashFile(ctx context.Context, f *os.File, st *unix.Stat_t) (string, int64, error) {
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size < 0 {
		return "", 0, ErrInvalid
	}
	k := damageHashKeyOf(st)
	start := time.Now()
	ctime := time.Unix(int64(st.Ctim.Sec), int64(st.Ctim.Nsec))
	saveable := start.Sub(ctime) >= damageHashMinAge
	h := sha256.New()
	var offset int64
	if saveable {
		if e, ok := damageHashLoad(k, start); ok {
			if e.digest != "" && sameDamageHashIdentity(int(f.Fd()), k) {
				return e.digest, st.Size, nil
			}
			if e.digest == "" && e.offset > 0 && e.offset <= st.Size && h.(encoding.BinaryUnmarshaler).UnmarshalBinary(e.state) == nil {
				offset = e.offset
			} else {
				h.Reset()
				offset = 0
			}
		}
	}
	var stop time.Time
	if d, ok := ctx.Deadline(); ok {
		stop = d.Add(-damageHashMargin)
	}
	save := func() {
		if !saveable || offset <= 0 || !sameDamageHashIdentity(int(f.Fd()), k) {
			damageHashForget(k)
			return
		}
		state, e := h.(encoding.BinaryMarshaler).MarshalBinary()
		if e != nil {
			damageHashForget(k)
			return
		}
		damageHashStore(k, damageHashEntry{offset: offset, state: state, saved: time.Now()})
	}
	r := io.NewSectionReader(f, offset, st.Size+1-offset)
	buf := make([]byte, damageHashChunk)
	for {
		if e := ctx.Err(); e != nil {
			save()
			return "", offset, e
		}
		if !stop.IsZero() && !damageHashClock().Before(stop) {
			save()
			return "", offset, ErrDamageHashIncomplete
		}
		n, e := r.Read(buf)
		if n > 0 {
			h.Write(buf[:n])
			offset += int64(n)
		}
		if e == io.EOF {
			break
		}
		if e != nil {
			damageHashForget(k)
			return "", offset, e
		}
	}
	digest := hex.EncodeToString(h.Sum(nil))
	if saveable && offset == st.Size && sameDamageHashIdentity(int(f.Fd()), k) {
		damageHashStore(k, damageHashEntry{offset: offset, digest: digest, saved: time.Now()})
	} else {
		damageHashForget(k)
	}
	return digest, offset, nil
}
