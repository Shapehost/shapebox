package hostruntime

import (
	"context"
	"encoding/json"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"time"
)

func (f *PersistentFleet) AcceptQualificationProvenance(ctx context.Context, c QualificationProvenanceAcceptance, g executiongrant.Grant, public string) (AcceptedQualificationProvenance, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var zero AcceptedQualificationProvenance
	now := time.Now().UTC()
	if !c.Valid() || !now.Before(c.ValidUntil) || executiongrant.VerifyCheckpointFor(public, g, executiongrant.QualificationProvenanceAcceptScope, c.SHA256(), c.NodeID, c.GenerationSHA256, c.ChallengeID, now) != nil {
		return zero, ErrInvalid
	}
	p, e := f.lookupQualificationProvenanceLocked(ctx, c.ChallengeID)
	if e != nil {
		return zero, e
	}
	record := AcceptedQualificationProvenance{Version: 1, Acceptance: c, Grant: g}
	if !record.ValidFor(p, public) {
		return zero, ErrRecoveryRequired
	}
	root, e := pinQualificationWorkspace(f.p.Workspace)
	if e != nil {
		return zero, e
	}
	defer root.Close()
	if !root.matches(p.Root) {
		return zero, ErrRecoveryRequired
	}
	old, found, e := readQualificationAcceptance(root, p, public)
	if e != nil {
		return zero, e
	}
	if found {
		if old.Acceptance.SHA256() != c.SHA256() {
			return zero, ErrProfileConflict
		}
		return old, nil
	}
	if e = ctx.Err(); e != nil {
		return zero, e
	}
	if executiongrant.VerifyCheckpointFor(public, g, executiongrant.QualificationProvenanceAcceptScope, c.SHA256(), c.NodeID, c.GenerationSHA256, c.ChallengeID, time.Now().UTC()) != nil {
		return zero, ErrInvalid
	}
	dir, e := root.captureDirectory(false)
	if e != nil {
		return zero, e
	}
	defer unix.Close(dir)
	raw, e := json.Marshal(record)
	if e != nil || len(raw) > 4096 {
		return zero, ErrInvalid
	}
	fd, e := unix.Openat(dir, c.ChallengeID+".accepted.json", unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return zero, e
	}
	file := os.NewFile(uintptr(fd), "qualification acceptance")
	defer file.Close()
	if _, e = file.Write(raw); e != nil {
		return zero, e
	}
	if e = file.Sync(); e != nil {
		return zero, e
	}
	if e = unix.Fsync(dir); e != nil {
		return zero, e
	}
	if !root.matches(p.Root) {
		return zero, ErrRecoveryRequired
	}
	return record, nil
}
func (f *PersistentFleet) LookupAcceptedQualificationProvenance(ctx context.Context, id, public string) (QualificationProvenance, AcceptedQualificationProvenance, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, e := f.lookupQualificationProvenanceLocked(ctx, id)
	if e != nil {
		return p, AcceptedQualificationProvenance{}, e
	}
	root, e := pinQualificationWorkspace(f.p.Workspace)
	if e != nil {
		return p, AcceptedQualificationProvenance{}, e
	}
	defer root.Close()
	record, found, e := readQualificationAcceptance(root, p, public)
	if e != nil {
		return p, record, e
	}
	if !found {
		return p, record, ErrNotFound
	}
	return p, record, nil
}
func readQualificationAcceptance(root *qualificationWorkspacePin, p QualificationProvenance, public string) (AcceptedQualificationProvenance, bool, error) {
	var r AcceptedQualificationProvenance
	dir, e := root.captureDirectory(false)
	if e != nil {
		return r, false, e
	}
	defer unix.Close(dir)
	fd, e := unix.Openat(dir, p.Receipt.OperationID+".accepted.json", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e == unix.ENOENT {
		return r, false, nil
	}
	if e != nil {
		return r, false, e
	}
	file := os.NewFile(uintptr(fd), "qualification acceptance")
	defer file.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0777 != 0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Size < 1 || st.Size > 4096 {
		return r, false, ErrRecoveryRequired
	}
	raw, e := io.ReadAll(io.LimitReader(file, 4097))
	if e != nil {
		return r, false, e
	}
	if decode(raw, &r) != nil || !r.ValidFor(p, public) || !root.matches(p.Root) {
		return r, false, ErrRecoveryRequired
	}
	canonical, _ := json.Marshal(r)
	if string(canonical) != string(raw) {
		return r, false, ErrRecoveryRequired
	}
	return r, true, file.Sync()
}
