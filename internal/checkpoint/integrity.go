package checkpoint

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"golang.org/x/sys/unix"
	"io"
	"os"
)

// ArtifactObservation describes bytes read successfully from an original published inode.
type ArtifactObservation struct {
	ExpectedSHA256 string `json:"expected_sha256"`
	ObservedSHA256 string `json:"observed_sha256"`
	Bytes          int64  `json:"bytes"`
	Device         uint64 `json:"device"`
	Inode          uint64 `json:"inode"`
}
type DiskRecoveryEvidence struct {
	Version          int                 `json:"version"`
	CheckpointID     string              `json:"checkpoint_id"`
	ManifestSHA256   string              `json:"manifest_sha256"`
	ProvenanceSHA256 string              `json:"provenance_sha256"`
	Memory           ArtifactObservation `json:"memory"`
	State            ArtifactObservation `json:"state"`
}

func (e DiskRecoveryEvidence) ValidFor(m Manifest) bool {
	if e.Version != 1 || !m.Valid() || e.CheckpointID != m.CheckpointID || e.ManifestSHA256 != m.SHA256() || !storeHash.MatchString(e.ProvenanceSHA256) {
		return false
	}
	for _, v := range []struct {
		o ArtifactObservation
		a Artifact
	}{{e.Memory, m.Artifacts.Memory}, {e.State, m.Artifacts.State}} {
		if v.o.ExpectedSHA256 != v.a.SHA256 || v.o.Bytes != v.a.Bytes || !storeHash.MatchString(v.o.ObservedSHA256) || v.o.Device == 0 || v.o.Inode == 0 {
			return false
		}
	}
	return (e.Memory.Device != e.State.Device || e.Memory.Inode != e.State.Inode) && (e.Memory.ExpectedSHA256 != e.Memory.ObservedSHA256 || e.State.ExpectedSHA256 != e.State.ObservedSHA256)
}
func (e DiskRecoveryEvidence) SHA256() string {
	b, _ := json.Marshal(e)
	h := sha256.Sum256(append([]byte("agents-cloud/checkpoint-disk-recovery/v1\x00"), b...))
	return hex.EncodeToString(h[:])
}

type publicationProvenance struct {
	Version   int                `json:"version"`
	Manifest  Manifest           `json:"manifest"`
	Directory collectionInode    `json:"directory"`
	Files     [5]collectionInode `json:"files"`
}

func (p publicationProvenance) valid() bool {
	if p.Version != 1 || !p.Manifest.Valid() || p.Directory.Inode == 0 || p.Directory.Device == 0 || p.Directory.Mode != unix.S_IFDIR|0700 || p.Directory.UID != uint32(os.Geteuid()) {
		return false
	}
	raw, e := manifestBytes(p.Manifest)
	if e != nil {
		return false
	}
	for i, v := range p.Files {
		size := int64(len(raw))
		if i < 4 {
			size = artifactList(p.Manifest)[i].artifact.Bytes
		}
		if v.Inode == 0 || v.Device != p.Directory.Device || v.Bytes != size || v.Mode != unix.S_IFREG|0600 || v.UID != p.Directory.UID || v.GID != p.Directory.GID || v.Links != 1 {
			return false
		}
		for j := 0; j < i; j++ {
			if v.Inode == p.Files[j].Inode {
				return false
			}
		}
	}
	return true
}
func provenanceHash(p publicationProvenance) string {
	b, _ := json.Marshal(p)
	h := sha256.Sum256(append([]byte("agents-cloud/checkpoint-publication/v1\x00"), b...))
	return hex.EncodeToString(h[:])
}
func readProvenance(root int, id, pin string) (publicationProvenance, bool, error) {
	var p publicationProvenance
	if !storeID.MatchString(id) || !storeHash.MatchString(pin) {
		return p, false, ErrInvalid
	}
	ok, e := readCollectionJSON(root, id+".provenance.json", &p)
	if e != nil || !ok {
		return p, ok, e
	}
	if !p.valid() || p.Manifest.CheckpointID != id || p.Manifest.SHA256() != pin {
		return p, false, ErrRecoveryRequired
	}
	return p, true, nil
}
func publishProvenance(root, dir int, m Manifest) error {
	p := publicationProvenance{Version: 1, Manifest: m.Canonical()}
	var e error
	p.Directory, e = collectionStat(dir)
	if e != nil {
		return e
	}
	for i, n := range collectionNames {
		f, e := openStoreFile(dir, n, 1<<50)
		if e != nil {
			return e
		}
		p.Files[i], e = collectionStat(int(f.Fd()))
		f.Close()
		if e != nil {
			return e
		}
	}
	if !p.valid() {
		return ErrRecoveryRequired
	}
	return writeCollectionJSON(root, m.CheckpointID+".provenance.json", p)
}
func samePublicationDirectory(a, b collectionInode) bool {
	return a.Device == b.Device && a.Inode == b.Inode && a.Mode == b.Mode && a.UID == b.UID && a.GID == b.GID
}
func inspectDiskRecoveryLocked(ctx context.Context, root int, id, pin string) (Manifest, DiskRecoveryEvidence, error) {
	var z Manifest
	var ev DiskRecoveryEvidence
	p, ok, e := readProvenance(root, id, pin)
	if e != nil {
		return z, ev, e
	}
	if !ok {
		return z, ev, ErrRecoveryRequired
	}
	dir, e := openCheckpointDir(root, id)
	if e != nil {
		return z, ev, e
	}
	defer unix.Close(dir)
	ds, e := collectionStat(dir)
	if e != nil || !samePublicationDirectory(ds, p.Directory) {
		return z, ev, ErrRecoveryRequired
	}
	names, e := inventory(dir, 5)
	if e != nil || len(names) != 5 {
		return z, ev, ErrRecoveryRequired
	}
	allowed := map[string]bool{}
	for _, n := range collectionNames {
		allowed[n] = true
	}
	for _, n := range names {
		if !allowed[n] {
			return z, ev, ErrRecoveryRequired
		}
	}
	ev = DiskRecoveryEvidence{Version: 1, CheckpointID: id, ManifestSHA256: pin, ProvenanceSHA256: provenanceHash(p)}
	for i, n := range collectionNames {
		f, e := openStoreFile(dir, n, p.Files[i].Bytes)
		if e != nil {
			return z, DiskRecoveryEvidence{}, e
		}
		beforeInfo, infoErr := f.Stat()
		st, e := collectionStat(int(f.Fd()))
		if infoErr != nil || e != nil || st != p.Files[i] {
			f.Close()
			return z, DiskRecoveryEvidence{}, ErrRecoveryRequired
		}
		h := sha256.New()
		count, e := io.CopyBuffer(h, ctxReader{ctx, io.LimitReader(f, p.Files[i].Bytes+1)}, make([]byte, 64<<10))
		afterInfo, infoErr := f.Stat()
		after, statErr := collectionStat(int(f.Fd()))
		f.Close()
		if e != nil {
			return z, DiskRecoveryEvidence{}, e
		}
		if infoErr != nil || !beforeInfo.ModTime().Equal(afterInfo.ModTime()) || statErr != nil || after != st || count != st.Bytes {
			return z, DiskRecoveryEvidence{}, ErrRecoveryRequired
		}
		var linked unix.Stat_t
		if unix.Fstatat(dir, n, &linked, unix.AT_SYMLINK_NOFOLLOW) != nil || uint64(linked.Dev) != st.Device || linked.Ino != st.Inode {
			return z, DiskRecoveryEvidence{}, ErrRecoveryRequired
		}
		digest := hex.EncodeToString(h.Sum(nil))
		expected := ""
		if i < 4 {
			expected = artifactList(p.Manifest)[i].artifact.SHA256
		} else {
			raw, _ := manifestBytes(p.Manifest)
			hh := sha256.Sum256(raw)
			expected = hex.EncodeToString(hh[:])
		}
		if i == 2 || i == 3 {
			o := ArtifactObservation{expected, digest, st.Bytes, st.Device, st.Inode}
			if i == 2 {
				ev.Memory = o
			} else {
				ev.State = o
			}
		} else if digest != expected {
			return z, DiskRecoveryEvidence{}, ErrRecoveryRequired
		}
	}
	if e = ctx.Err(); e != nil {
		return z, DiskRecoveryEvidence{}, e
	}
	if !ev.ValidFor(p.Manifest) {
		return z, DiskRecoveryEvidence{}, ErrRecoveryRequired
	}
	return p.Manifest, ev, nil
}

// InspectDiskRecovery never infers corruption from failed I/O or changed metadata.
func (s *Reader) InspectDiskRecovery(ctx context.Context, id, pin string) (m Manifest, evidence DiskRecoveryEvidence, err error) {
	err = s.withLocked(ctx, func(root int) error {
		var e error
		m, evidence, e = inspectDiskRecoveryLocked(ctx, root, id, pin)
		return e
	})
	return
}
func verifyDiskRecoveryLocked(ctx context.Context, root int, id, pin string, evidence DiskRecoveryEvidence) (Manifest, error) {
	m, actual, e := inspectDiskRecoveryLocked(ctx, root, id, pin)
	if e != nil {
		return Manifest{}, e
	}
	if evidence != actual {
		return Manifest{}, ErrConflict
	}
	return m, nil
}
func (s *Reader) VerifyDiskRecovery(ctx context.Context, id, pin string, evidence DiskRecoveryEvidence) (m Manifest, err error) {
	err = s.withLocked(ctx, func(root int) error {
		var e error
		m, e = verifyDiskRecoveryLocked(ctx, root, id, pin, evidence)
		return e
	})
	return
}
func (s *Reader) OwnershipDiskRecovery(ctx context.Context, id, pin string, evidence DiskRecoveryEvidence) (o Ownership, err error) {
	err = s.withLocked(ctx, func(root int) error {
		m, e := verifyDiskRecoveryLocked(ctx, root, id, pin, evidence)
		if e != nil {
			return e
		}
		var ok bool
		o, ok, e = readOwnership(root, m)
		if e != nil {
			return e
		}
		if !ok {
			return ErrRecoveryRequired
		}
		return nil
	})
	return
}

// ReadPublicationMetadata validates retained publication provenance, not payload readiness.
// Missing legacy provenance is reported false and is never backfilled.
func (s *Reader) ReadPublicationMetadata(ctx context.Context, id, pin string) (found bool, err error) {
	err = s.withLocked(ctx, func(root int) error {
		p, ok, e := readProvenance(root, id, pin)
		if e != nil {
			return e
		}
		if !ok {
			return nil
		}
		found = true
		_, _, collected, e := collectionOwnershipMetadata(root, id, pin)
		if e != nil {
			// A transition collection writes its own receipt shape under the
			// same "<id>.collected.json" name; the ordinary reader refuses it.
			if _, transition, te := readTransitionCollectionLocked(root, id, pin); te == nil && transition {
				return nil
			}
			return e
		}
		if collected {
			return nil
		}
		dir, e := openCheckpointDir(root, id)
		if e != nil {
			return e
		}
		defer unix.Close(dir)
		raw, e := readStoreFile(dir, manifestFileName, MaxManifestBytes)
		if e != nil {
			return e
		}
		m, e := DecodeManifest(raw)
		if e != nil || m.SHA256() != p.Manifest.SHA256() {
			return ErrRecoveryRequired
		}
		return nil
	})
	return
}
func (s *Store) RetireDamaged(ctx context.Context, id, pin string, evidence DiskRecoveryEvidence) (out Ownership, err error) {
	err = s.withOwned(ctx, func(root int) error {
		if _, o, found, e := collectionOwnershipMetadata(root, id, pin); e != nil {
			return e
		} else if found {
			var in collectionIntent
			ok, e := readCollectionJSON(root, id+".collection-intent.json", &in)
			if e != nil {
				return e
			}
			if !ok || !sameIntegrity(in.Integrity, &evidence) || validateDamagedCollection(root, in) != nil {
				return ErrConflict
			}
			if e = replayBarrier(root); e != nil {
				return e
			}
			out = o
			return nil
		}
		m, e := verifyDiskRecoveryLocked(ctx, root, id, pin, evidence)
		if e != nil {
			return e
		}
		o, ok, e := readOwnership(root, m)
		if e != nil {
			return e
		}
		if !ok {
			return ErrRecoveryRequired
		}
		if o.Phase == "retired" {
			if o.Revision != 2 || o.SourceExit == nil || o.Resume != nil || o.Runtime != nil || o.ResumeExit != nil {
				return ErrBusy
			}
			if e = replayBarrier(root); e != nil {
				return e
			}
			out = o
			return nil
		}
		if o.Phase != "source_exited" || o.Revision != 1 || o.Resume != nil || o.Runtime != nil || o.ResumeExit != nil {
			return ErrBusy
		}
		o.Phase = "retired"
		o.Revision++
		if e = ctx.Err(); e != nil {
			return e
		}
		if e = writeOwnership(root, m, o); e != nil {
			return e
		}
		out = o
		return nil
	})
	return
}
func (s *Store) CollectDamaged(ctx context.Context, id, pin string, evidence DiskRecoveryEvidence) (CollectionReceipt, error) {
	return s.collectWithIntegrity(ctx, id, pin, &evidence, nil)
}

func validateIntegrityProvenance(root int, m Manifest, e DiskRecoveryEvidence) (publicationProvenance, error) {
	p, ok, err := readProvenance(root, m.CheckpointID, m.SHA256())
	if err != nil {
		return p, err
	}
	if !ok || !e.ValidFor(m) || provenanceHash(p) != e.ProvenanceSHA256 {
		return p, ErrRecoveryRequired
	}
	for _, x := range []struct {
		o ArtifactObservation
		i int
	}{{e.Memory, 2}, {e.State, 3}} {
		v := p.Files[x.i]
		if x.o.Device != v.Device || x.o.Inode != v.Inode || x.o.Bytes != v.Bytes {
			return p, ErrRecoveryRequired
		}
	}
	return p, nil
}
func validateDamagedCollection(root int, in collectionIntent) error {
	if in.Integrity == nil {
		return nil
	}
	p, e := validateIntegrityProvenance(root, in.Manifest, *in.Integrity)
	if e != nil {
		return e
	}
	if !samePublicationDirectory(in.Directory, p.Directory) || in.Files != p.Files || in.Ownership.Revision != 2 || in.Ownership.SourceExit == nil || in.Ownership.Resume != nil || in.Ownership.Runtime != nil || in.Ownership.ResumeExit != nil {
		return ErrRecoveryRequired
	}
	return nil
}
func verifyDamagedSurvivor(ctx context.Context, f *os.File, name string, in collectionIntent) error {
	if in.Integrity == nil {
		return nil
	}
	var expected string
	switch name {
	case MemoryFileName:
		expected = in.Integrity.Memory.ObservedSHA256
	case StateFileName:
		expected = in.Integrity.State.ObservedSHA256
	case RootFileName:
		expected = in.Manifest.Artifacts.Root.SHA256
	case DataFileName:
		expected = in.Manifest.Artifacts.Data.SHA256
	case manifestFileName:
		raw, _ := manifestBytes(in.Manifest)
		h := sha256.Sum256(raw)
		expected = hex.EncodeToString(h[:])
	default:
		return ErrRecoveryRequired
	}
	before, e := f.Stat()
	if e != nil {
		return e
	}
	h := sha256.New()
	n, e := io.CopyBuffer(h, ctxReader{ctx, io.LimitReader(f, before.Size()+1)}, make([]byte, 64<<10))
	if e != nil {
		return e
	}
	after, e := f.Stat()
	if e != nil {
		return e
	}
	if n != before.Size() || !before.ModTime().Equal(after.ModTime()) || hex.EncodeToString(h.Sum(nil)) != expected {
		return ErrRecoveryRequired
	}
	return nil
}
