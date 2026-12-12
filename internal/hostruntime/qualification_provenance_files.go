package hostruntime

import (
	"encoding/json"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const qualificationProvenanceMaxRecords = 256
const qualificationProvenanceBudgetMiB = 17

type qualificationWorkspacePin struct {
	fd       int
	path     string
	identity ObjectIdentity
}

func pinQualificationWorkspace(path string) (*qualificationWorkspacePin, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, ErrInvalid
	}
	fd, e := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if part == "" {
			unix.Close(fd)
			return nil, ErrInvalid
		}
		next, e := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		unix.Close(fd)
		if e != nil {
			return nil, e
		}
		fd = next
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || st.Mode&0022 != 0 || (st.Uid != 0 && st.Uid != uint32(os.Geteuid())) {
			unix.Close(fd)
			return nil, ErrRecoveryRequired
		}
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&0777 != 0700 || st.Uid != uint32(os.Geteuid()) {
		unix.Close(fd)
		return nil, ErrRecoveryRequired
	}
	return &qualificationWorkspacePin{fd: fd, path: path, identity: ObjectIdentity{uint64(st.Dev), st.Ino}}, nil
}
func (p *qualificationWorkspacePin) Close() { unix.Close(p.fd) }
func (p *qualificationWorkspacePin) matches(g HostGeneration) bool {
	var st, named unix.Stat_t
	return unix.Fstat(p.fd, &st) == nil && unix.Lstat(p.path, &named) == nil && st.Mode&0777 == 0700 && st.Uid == uint32(os.Geteuid()) && p.identity == (ObjectIdentity{uint64(st.Dev), st.Ino}) && p.identity == (ObjectIdentity{uint64(named.Dev), named.Ino}) && p.identity.Inode == g.WorkspaceInode && workspaceMatchesFD(p.fd, g, p.identity.Device) && named.Mode&unix.S_IFMT == unix.S_IFDIR
}
func (p *qualificationWorkspacePin) captureDirectory(create bool) (int, error) {
	if create {
		if e := durableNamespace("mkdir", "qualification-provenance", func() error { return unix.Mkdirat(p.fd, "qualification-provenance", 0700) }); e != nil && e != unix.EEXIST {
			return -1, e
		}
		if e := durableSyncDir(p.fd, "qualification-provenance"); e != nil {
			return -1, e
		}
	}
	fd, e := unix.Openat(p.fd, "qualification-provenance", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return -1, e
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&0777 != 0700 || st.Uid != uint32(os.Geteuid()) {
		unix.Close(fd)
		return -1, ErrRecoveryRequired
	}
	return fd, nil
}
func writeQualificationProvenance(root *qualificationWorkspacePin, p QualificationProvenance) error {
	if !p.Valid() || !root.matches(p.Root) {
		return ErrRecoveryRequired
	}
	dir, e := root.captureDirectory(true)
	if e != nil {
		return e
	}
	defer unix.Close(dir)
	duplicate, e := unix.Dup(dir)
	if e != nil {
		return e
	}
	directory := os.NewFile(uintptr(duplicate), "qualification provenance directory")
	entries, e := directory.ReadDir(2*qualificationProvenanceMaxRecords + 1)
	directory.Close()
	if e != nil && e != io.EOF {
		return e
	}
	captures := 0
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".capture.json") {
			captures++
		} else if !strings.HasSuffix(entry.Name(), ".accepted.json") {
			return ErrRecoveryRequired
		}
	}
	if captures >= qualificationProvenanceMaxRecords || len(entries) > 2*qualificationProvenanceMaxRecords {
		return ErrRecoveryRequired
	}
	raw, e := json.Marshal(p)
	if e != nil || len(raw) > CheckpointPrelaunchMaxBytes {
		return ErrInvalid
	}
	name := p.Receipt.OperationID + ".capture.json"
	fd := -1
	e = durableNamespace("create", "qualification:"+name, func() error {
		var err error
		fd, err = unix.Openat(dir, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
		return err
	})
	if e != nil {
		if fd >= 0 {
			unix.Close(fd)
		}
		return e
	}
	f := os.NewFile(uintptr(fd), "qualification provenance")
	defer f.Close()
	if _, e = durableWriter(f, "qualification:"+name).Write(raw); e != nil {
		return poisonQualificationRecord(f, dir, name, e)
	}
	if e = durableSyncFile(f, "qualification:"+name); e != nil {
		return poisonQualificationRecord(f, dir, name, e)
	}
	if e = durableSyncDir(dir, "qualification:"+name); e != nil {
		return e
	}
	if !root.matches(p.Root) {
		return ErrRecoveryRequired
	}
	return nil
}
func readQualificationProvenance(root *qualificationWorkspacePin, id string) (QualificationProvenance, error) {
	return readQualificationProvenanceMode(root, id, true)
}

// qualificationCaptureBarrier fsyncs the capture directory once for a scan
// that read its records with readQualificationProvenanceData.
func qualificationCaptureBarrier(root *qualificationWorkspacePin) error {
	dir, e := root.captureDirectory(false)
	if e != nil {
		return e
	}
	defer unix.Close(dir)
	return durableSyncDir(dir, "read:qualification-provenance")
}

// readQualificationProvenanceData fsyncs only the record's data; the scan
// calls qualificationCaptureBarrier after its last read.
func readQualificationProvenanceData(root *qualificationWorkspacePin, id string) (QualificationProvenance, error) {
	return readQualificationProvenanceMode(root, id, false)
}

func readQualificationProvenanceMode(root *qualificationWorkspacePin, id string, barrier bool) (QualificationProvenance, error) {
	var p QualificationProvenance
	dir, e := root.captureDirectory(false)
	if e == unix.ENOENT {
		return p, ErrNotFound
	}
	if e != nil {
		return p, e
	}
	defer unix.Close(dir)
	fd, e := unix.Openat(dir, id+".capture.json", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e == unix.ENOENT {
		return p, ErrNotFound
	}
	if e != nil {
		return p, e
	}
	f := os.NewFile(uintptr(fd), "qualification provenance")
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0777 != 0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Size < 1 || st.Size > CheckpointPrelaunchMaxBytes {
		return p, ErrRecoveryRequired
	}
	raw, e := io.ReadAll(io.LimitReader(f, CheckpointPrelaunchMaxBytes+1))
	if e != nil {
		return p, e
	}
	if decode(raw, &p) != nil || !p.Valid() || p.Receipt.OperationID != id || !root.matches(p.Root) {
		return QualificationProvenance{}, ErrRecoveryRequired
	}
	canonical, _ := json.Marshal(p)
	if string(canonical) != string(raw) {
		return QualificationProvenance{}, ErrRecoveryRequired
	}
	// Lookups, the acceptance replay and transition evidence trust this
	// record. Its writer may have died (or its fsync failed) before the
	// directory fsync, so make the name durable too before it counts.
	if e = durableSyncFile(f, "read:"+id+".capture.json"); e != nil || !barrier {
		return p, e
	}
	return p, durableSyncDir(dir, "read:"+id+".capture.json")
}

// poisonQualificationRecord empties an in-place record whose write or data
// fsync failed, as writeExclusive does, so that no reader can accept bytes a
// power cut may not preserve (an empty record is refused). If it cannot be
// emptied its name is removed instead.
func poisonQualificationRecord(f *os.File, dir int, name string, cause error) error {
	if te := durableTruncate(f, 0, "poison:"+name); te != nil {
		return errors.Join(cause, te, durableNamespace("unlink", "poison:"+name, func() error { return unix.Unlinkat(dir, name, 0) }))
	}
	return cause
}
