package hostruntime

import (
	"encoding/json"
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
	return unix.Fstat(p.fd, &st) == nil && unix.Lstat(p.path, &named) == nil && st.Mode&0777 == 0700 && st.Uid == uint32(os.Geteuid()) && p.identity == (ObjectIdentity{uint64(st.Dev), st.Ino}) && p.identity == (ObjectIdentity{uint64(named.Dev), named.Ino}) && p.identity == (ObjectIdentity{g.WorkspaceDevice, g.WorkspaceInode}) && named.Mode&unix.S_IFMT == unix.S_IFDIR
}
func (p *qualificationWorkspacePin) captureDirectory(create bool) (int, error) {
	if create {
		if e := unix.Mkdirat(p.fd, "qualification-provenance", 0700); e != nil && e != unix.EEXIST {
			return -1, e
		}
		if e := unix.Fsync(p.fd); e != nil {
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
	fd, e := unix.Openat(dir, p.Receipt.OperationID+".capture.json", unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), "qualification provenance")
	defer f.Close()
	if _, e = f.Write(raw); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = unix.Fsync(dir); e != nil {
		return e
	}
	if !root.matches(p.Root) {
		return ErrRecoveryRequired
	}
	return nil
}
func readQualificationProvenance(root *qualificationWorkspacePin, id string) (QualificationProvenance, error) {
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
	return p, f.Sync()
}
