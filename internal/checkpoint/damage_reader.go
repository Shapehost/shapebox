package checkpoint

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"os"
	"sort"
	"time"

	"golang.org/x/sys/unix"
)

// CKP-10 slice S1 (docs/design/checkpoint-damaged-recovery.md §2.1): the
// read-only damage diagnosis of one published checkpoint. Under the store
// lock, without the orphan-temporary sweep, it observes the five publication objects, the provenance record, the
// ownership journal and the directory, and derives the class. It opens
// every name without following links, never writes, never repairs, never
// backfills provenance and never removes anything. It reports; it decides
// nothing.

// damageRecordKeep bounds the bytes of a record (provenance, ownership) the
// diagnosis keeps for decoding. The whole file is still hashed.
const damageRecordKeep = 128 << 10

// DiagnoseDamage diagnoses checkpoint m.CheckpointID against the
// control-plane-pinned manifest m. root and data are the source owner's
// retained disk statuses, which the caller observes outside the store
// (§2.3). The only errors are an invalid request, a store that cannot be
// locked, a conflicting export hold, and cancellation. Damage is an observation.
func (s *Reader) DiagnoseDamage(ctx context.Context, m Manifest, trigger string, root, data SourceDiskObservation) (DamageDiagnosis, error) {
	if !m.Valid() || !validTrigger(trigger) || !validSourceDisk(root) || !validSourceDisk(data) {
		return DamageDiagnosis{}, ErrInvalid
	}
	raw, e := manifestBytes(m)
	if e != nil {
		return DamageDiagnosis{}, ErrInvalid
	}
	var d DamageDiagnosis
	e = s.withLockedNoSweep(ctx, func(fd int) error {
		var e error
		if err := requireNoExportHold(fd, m.CheckpointID); err != nil {
			return err
		}
		d, e = diagnoseDamageLocked(ctx, fd, m, raw)
		return e
	})
	if e != nil {
		return DamageDiagnosis{}, e
	}
	d.Trigger, d.SourceRoot, d.SourceData = trigger, root, data
	d.Class = DeriveDamageClass(d.Objects, d.Directory)
	d.ObservedAt = time.Now().UTC()
	if !d.Valid() {
		return DamageDiagnosis{}, ErrRecoveryRequired
	}
	return d, nil
}

func diagnoseDamageLocked(ctx context.Context, root int, m Manifest, manifestRaw []byte) (DamageDiagnosis, error) {
	id, pin := m.CheckpointID, m.SHA256()
	d := DamageDiagnosis{Version: DamageDiagnosisVersion, CheckpointID: id, ManifestSHA256: pin}
	prov, o, e := observeDamageProvenance(ctx, root, id, pin)
	if e != nil {
		return d, e
	}
	d.Objects[5] = o
	// Expected identities: the manifest's sizes and digests, plus the
	// published inodes when a valid provenance record names them.
	var expected [5]ObjectIdentity
	for i, a := range artifactList(m) {
		expected[i] = ObjectIdentity{Bytes: a.artifact.Bytes, SHA256: a.artifact.SHA256}
	}
	mh := sha256.Sum256(manifestRaw)
	expected[4] = ObjectIdentity{Bytes: int64(len(manifestRaw)), SHA256: hex.EncodeToString(mh[:])}
	if prov != nil {
		for i, f := range prov.Files {
			expected[i].Device, expected[i].Inode, expected[i].Mode, expected[i].UID, expected[i].GID, expected[i].Links = f.Device, f.Inode, f.Mode, f.UID, f.GID, f.Links
		}
	}
	dir, e := unix.Openat(root, id, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	switch {
	case errors.Is(e, unix.ENOENT):
		for i, n := range collectionNames {
			d.Objects[i] = ObjectObservation{Name: n, State: ObjectMissing, Expected: expected[i]}
		}
	case e != nil:
		// A symbolic link or a non-directory under the checkpoint's name
		// is a replaced directory; nothing below it is read.
		d.Directory.Substituted = errors.Is(e, unix.ELOOP) || errors.Is(e, unix.ENOTDIR)
		for i, n := range collectionNames {
			d.Objects[i] = ObjectObservation{Name: n, State: ObjectUnreadable, Expected: expected[i], Errno: damageErrno(e)}
		}
	default:
		defer unix.Close(dir)
		st, e := collectionStat(dir)
		if e != nil {
			return d, e
		}
		if prov != nil {
			d.Directory.Substituted = !samePublicationDirectory(st, prov.Directory)
		} else {
			d.Directory.Substituted = st.Mode != unix.S_IFDIR|0700 || st.UID != uint32(os.Geteuid())
		}
		if d.Directory.Foreign, d.Directory.ForeignTruncated, e = damageForeignNames(dir); e != nil {
			return d, e
		}
		for i, n := range collectionNames {
			if d.Objects[i], e = observeDamageObject(ctx, dir, n, expected[i], prov != nil); e != nil {
				return d, e
			}
		}
	}
	o, owner, e := observeDamageOwnership(ctx, root, m)
	if e != nil {
		return d, e
	}
	d.Objects[6] = o
	if owner != nil {
		d.OwnershipPhase, d.OwnershipRevision = owner.Phase, int64(owner.Revision)
	}
	return d, ctx.Err()
}

// damageForeignNames lists the directory's names that are not one of the
// five publication objects, hashed (never echoed), sorted, at most
// MaxForeignNames.
func damageForeignNames(dir int) ([]string, bool, error) {
	fd, e := unix.Openat(dir, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, false, e
	}
	f := os.NewFile(uintptr(fd), "checkpoint-directory")
	defer f.Close()
	allowed := map[string]bool{}
	for _, n := range collectionNames {
		allowed[n] = true
	}
	seen := map[string]bool{}
	var hashed []string
	for {
		names, e := f.Readdirnames(256)
		for _, n := range names {
			if allowed[n] {
				continue
			}
			h := sha256.Sum256([]byte("agents-cloud/checkpoint-damage-foreign-name/v1\x00" + n))
			v := hex.EncodeToString(h[:])
			if !seen[v] {
				seen[v] = true
				hashed = append(hashed, v)
			}
		}
		if errors.Is(e, io.EOF) || len(names) == 0 && e == nil {
			break
		}
		if e != nil {
			return nil, false, e
		}
		// A directory with this many extra names is reported truncated;
		// the remaining names are not read.
		if len(hashed) > 4096 {
			break
		}
	}
	sort.Strings(hashed)
	if len(hashed) > MaxForeignNames {
		return hashed[:MaxForeignNames], true, nil
	}
	return hashed, false, nil
}

func damageErrno(e error) int {
	var n unix.Errno
	if errors.As(e, &n) && n != 0 {
		return int(n)
	}
	return int(unix.EIO)
}

func damageIdentity(st *unix.Stat_t) ObjectIdentity {
	return ObjectIdentity{Device: uint64(st.Dev), Inode: uint64(st.Ino), Bytes: st.Size, Mode: uint32(st.Mode), UID: st.Uid, GID: st.Gid, Links: uint64(st.Nlink), MTimeNS: st.Mtim.Nano()}
}

func damageSameStat(a, b *unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Size == b.Size && a.Mode == b.Mode && a.Uid == b.Uid && a.Gid == b.Gid && a.Nlink == b.Nlink && a.Mtim == b.Mtim
}

// damageRead is one bounded observation of name in dir: its identity, and for
// a regular file the digest of a complete read with stable stats before and
// after (§2.1), plus at most keep bytes of the content. state is "" for a
// complete stable read of a regular file still linked under name; otherwise
// it is the state the read alone already proves.
type damageRead struct {
	state    string
	errno    int
	observed *ObjectIdentity
	kept     []byte
}

func readDamageObject(ctx context.Context, dir int, name string, keep int64) (damageRead, error) {
	var r damageRead
	fd, e := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(e, unix.ENOENT) {
		r.state = ObjectMissing
		return r, nil
	}
	if e != nil {
		r.state, r.errno = ObjectUnreadable, damageErrno(e)
		var st unix.Stat_t
		if unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil {
			id := damageIdentity(&st)
			r.observed = &id
			if st.Mode&unix.S_IFMT != unix.S_IFREG {
				r.state, r.errno = ObjectSubstituted, 0
			}
		}
		return r, nil
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var before unix.Stat_t
	if e = unix.Fstat(fd, &before); e != nil {
		r.state, r.errno = ObjectUnreadable, damageErrno(e)
		return r, nil
	}
	id := damageIdentity(&before)
	r.observed = &id
	if before.Mode&unix.S_IFMT != unix.S_IFREG {
		r.state = ObjectSubstituted
		return r, nil
	}
	var n int64
	if keep > 0 {
		// A store record: small, decoded from the kept bytes, never cached.
		h := sha256.New()
		var buf limitedBuffer
		buf.limit = keep
		n, e = io.CopyBuffer(io.MultiWriter(h, &buf), ctxReader{ctx, f}, make([]byte, 64<<10))
		id.SHA256 = digestOf(h)
		r.kept = buf.b
	} else {
		// A publication object: bounded incremental hashing (S2,
		// damage_hash.go). Running out of budget is not an observation.
		id.SHA256, n, e = DamageHashFile(ctx, f, &before)
		if errors.Is(e, ErrDamageHashIncomplete) {
			return r, e
		}
	}
	if err := ctx.Err(); err != nil {
		return r, err
	}
	if e != nil {
		r.state, r.errno = ObjectUnreadable, damageErrno(e)
		id.SHA256 = ""
		return r, nil
	}
	var after, linked unix.Stat_t
	afterErr := unix.Fstat(fd, &after)
	linkErr := unix.Fstatat(dir, name, &linked, unix.AT_SYMLINK_NOFOLLOW)
	switch {
	case linkErr != nil || linked.Dev != before.Dev || linked.Ino != before.Ino:
		// The name now points to another inode (§1.2 D4).
		r.state = ObjectSubstituted
	case afterErr != nil || !damageSameStat(&before, &after) || n != before.Size:
		// Size or mtime changed during the read (§1.2 D4).
		r.state = ObjectMetadataChanged
	}
	return r, nil
}

func digestOf(h hash.Hash) string { return hex.EncodeToString(h.Sum(nil)) }

// limitedBuffer keeps the first limit+1 bytes written to it and discards the
// rest, so a caller can tell an oversized record from one that fits.
type limitedBuffer struct {
	b     []byte
	limit int64
}

func (w *limitedBuffer) Write(p []byte) (int, error) {
	if room := w.limit + 1 - int64(len(w.b)); room > 0 {
		if int64(len(p)) < room {
			room = int64(len(p))
		}
		w.b = append(w.b, p[:room]...)
	}
	return len(p), nil
}

// observeDamageObject classifies one publication object. With provenance,
// identity is the published inode: another inode is substituted, the same
// inode with another size, mode, owner, group or link count is
// metadata_changed. Without provenance (D6, or D7 where the record is not
// usable) the store's own rules stand in: a regular 0600 file of the euid
// with one link and the manifest's size. Content is then compared with the
// manifest digest.
func observeDamageObject(ctx context.Context, dir int, name string, expected ObjectIdentity, published bool) (ObjectObservation, error) {
	o := ObjectObservation{Name: name, Expected: expected}
	r, e := readDamageObject(ctx, dir, name, 0)
	if e != nil {
		return o, e
	}
	o.Observed, o.Errno = r.observed, r.errno
	if r.state != "" && r.state != ObjectMetadataChanged {
		o.State = r.state
		return o, nil
	}
	id := *r.observed
	switch {
	case published && (id.Device != expected.Device || id.Inode != expected.Inode):
		o.State = ObjectSubstituted
	case r.state == ObjectMetadataChanged:
		o.State = ObjectMetadataChanged
	case published && (id.Bytes != expected.Bytes || id.Mode != expected.Mode || id.UID != expected.UID || id.GID != expected.GID || id.Links != expected.Links):
		o.State = ObjectMetadataChanged
	case !published && (id.Mode != unix.S_IFREG|0600 || id.UID != uint32(os.Geteuid()) || id.Links != 1 || id.Bytes != expected.Bytes):
		o.State = ObjectMetadataChanged
	case id.SHA256 != expected.SHA256:
		o.State = ObjectDigestMismatch
	default:
		o.State = ObjectIntact
	}
	return o, nil
}

// damageRecordMetadataValid is the store's rule for its own records.
func damageRecordMetadataValid(id ObjectIdentity) bool {
	return id.Mode == unix.S_IFREG|0600 && id.UID == uint32(os.Geteuid()) && id.Links == 1
}

// observeDamageProvenance observes <id>.provenance.json. It returns the
// record only when it is intact: present, the store's metadata, and the
// exact canonical bytes readProvenance accepts for this pin. A present
// record that is anything else derives D7.
func observeDamageProvenance(ctx context.Context, root int, id, pin string) (*publicationProvenance, ObjectObservation, error) {
	o := ObjectObservation{Name: ProvenanceObjectName}
	r, e := readDamageObject(ctx, root, id+ProvenanceObjectName, damageRecordKeep)
	if e != nil {
		return nil, o, e
	}
	o.Observed, o.Errno = r.observed, r.errno
	if r.state != "" {
		o.State = r.state
		return nil, o, nil
	}
	if !damageRecordMetadataValid(*r.observed) {
		o.State = ObjectMetadataChanged
		return nil, o, nil
	}
	var p publicationProvenance
	if int64(len(r.kept)) > damageRecordKeep || decodeCollectionJSON(r.kept, &p) != nil || !p.valid() || p.Manifest.CheckpointID != id || p.Manifest.SHA256() != pin {
		o.State = ObjectDigestMismatch
		return nil, o, nil
	}
	o.State = ObjectIntact
	return &p, o, nil
}

// observeDamageOwnership observes <id>.ownership.json the same way, and
// returns the decoded record when it is intact.
func observeDamageOwnership(ctx context.Context, root int, m Manifest) (ObjectObservation, *Ownership, error) {
	o := ObjectObservation{Name: OwnershipObjectName}
	r, e := readDamageObject(ctx, root, m.CheckpointID+OwnershipObjectName, ownershipMaxBytes)
	if e != nil {
		return o, nil, e
	}
	o.Observed, o.Errno = r.observed, r.errno
	if r.state != "" {
		o.State = r.state
		return o, nil, nil
	}
	if !damageRecordMetadataValid(*r.observed) {
		o.State = ObjectMetadataChanged
		return o, nil, nil
	}
	owner, e := decodeOwnership(r.kept, m)
	if e != nil {
		o.State = ObjectDigestMismatch
		return o, nil, nil
	}
	o.State = ObjectIntact
	return o, &owner, nil
}

// VerifyDamageSourceExit reopens the ownership journal after a grant wait.
// The damaged publication itself may be unreadable. Compare the journal
// against the pinned manifest, original observation and exact source exit
// without running a sweep or rereading the large publication objects.
func (s *Reader) VerifyDamageSourceExit(ctx context.Context, m Manifest, d DamageDiagnosis, exit ExitProof) error {
	if !DamageSourceExitMatches(d, m, exit) {
		return ErrInvalid
	}
	return s.withLockedNoSweep(ctx, func(fd int) error {
		return verifyDamageSourceExitLocked(ctx, fd, m, d, exit)
	})
}

func verifyDamageSourceExitLocked(ctx context.Context, fd int, m Manifest, d DamageDiagnosis, exit ExitProof) error {
	if err := requireNoExportHold(fd, m.CheckpointID); err != nil {
		return err
	}
	o, owner, err := observeDamageOwnership(ctx, fd, m)
	if err != nil {
		return err
	}
	if owner == nil || owner.SourceExit == nil || *owner.SourceExit != exit || o.State != ObjectIntact || o.Observed == nil || *o.Observed != *d.Objects[6].Observed {
		return ErrRecoveryRequired
	}
	return ctx.Err()
}

// VerifyMissingManifestHold checks only the evidence needed to retain a fleet
// reservation. It never authenticates payload contents or authorizes recovery.
func (s *Reader) VerifyMissingManifestHold(ctx context.Context, m Manifest, d DamageDiagnosis, exit ExitProof) error {
	if !DamageSourceExitMatches(d, m, exit) || d.Class != DamageD3 || d.Objects[4].State != ObjectMissing ||
		d.Objects[5].State != ObjectIntact || len(d.Directory.Foreign) != 0 {
		return ErrInvalid
	}
	for _, o := range d.Objects[:4] {
		if o.State != ObjectIntact {
			return ErrInvalid
		}
	}
	return s.withLockedNoSweep(ctx, func(root int) error {
		// A payload substituted for a record must not cause a full disk
		// read during accounting. The observation helpers hash whole files.
		for _, record := range d.Objects[5:] {
			var st unix.Stat_t
			if unix.Fstatat(root, m.CheckpointID+record.Name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil ||
				st.Size > damageRecordKeep || !damageRecordMetadataValid(damageIdentity(&st)) {
				return ErrRecoveryRequired
			}
		}
		if err := verifyDamageSourceExitLocked(ctx, root, m, d, exit); err != nil {
			return err
		}
		p, o, err := observeDamageProvenance(ctx, root, m.CheckpointID, m.SHA256())
		if err != nil {
			return err
		}
		if p == nil || o.Observed == nil || *o.Observed != *d.Objects[5].Observed {
			return ErrRecoveryRequired
		}
		dir, err := unix.Openat(root, m.CheckpointID, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return ErrRecoveryRequired
		}
		defer unix.Close(dir)
		st, err := collectionStat(dir)
		if err != nil || !samePublicationDirectory(st, p.Directory) {
			return ErrRecoveryRequired
		}
		// Check the four original files by metadata only. An exact count
		// also excludes foreign entries and a reappearing manifest.
		names, err := inventory(dir, 4)
		if err != nil || len(names) != 4 {
			return ErrRecoveryRequired
		}
		for i, name := range collectionNames[:4] {
			var file unix.Stat_t
			if unix.Fstatat(dir, name, &file, unix.AT_SYMLINK_NOFOLLOW) != nil {
				return ErrRecoveryRequired
			}
			got := damageIdentity(&file)
			want := *d.Objects[i].Observed
			want.SHA256 = ""
			if got != want || !linkedCollectionEntry(dir, name, p.Files[i]) {
				return ErrRecoveryRequired
			}
		}
		var manifest unix.Stat_t
		if unix.Fstatat(dir, manifestFileName, &manifest, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT ||
			!linkedCollectionEntry(root, m.CheckpointID, p.Directory) {
			return ErrRecoveryRequired
		}
		return ctx.Err()
	})
}
