package hostruntime

import (
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/executiongrant"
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
	name := c.ChallengeID + ".accepted.json"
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
		return zero, e
	}
	file := os.NewFile(uintptr(fd), "qualification acceptance")
	defer file.Close()
	if _, e = durableWriter(file, "qualification:"+name).Write(raw); e != nil {
		return zero, poisonQualificationRecord(file, dir, name, e)
	}
	if e = durableSyncFile(file, "qualification:"+name); e != nil {
		return zero, poisonQualificationRecord(file, dir, name, e)
	}
	if e = durableSyncDir(dir, "qualification:"+name); e != nil {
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
	return readQualificationAcceptanceMode(root, p, public, true)
}

// readQualificationAcceptanceData is the retention scan's reader: the record
// must be structurally bound to the capture, but no issuer key is available
// so the grant signature is not verified, and only the record's data is
// fsynced (the scan calls qualificationCaptureBarrier after its last read).
func readQualificationAcceptanceData(root *qualificationWorkspacePin, p QualificationProvenance) (AcceptedQualificationProvenance, bool, error) {
	return readQualificationAcceptanceMode(root, p, "", false)
}

func readQualificationAcceptanceMode(root *qualificationWorkspacePin, p QualificationProvenance, public string, signed bool) (AcceptedQualificationProvenance, bool, error) {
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
	valid := false
	if decode(raw, &r) == nil {
		if signed {
			valid = r.ValidFor(p, public)
		} else {
			valid = r.Version == 1 && r.Acceptance.ValidFor(p)
		}
	}
	if !valid || !root.matches(p.Root) {
		return r, false, ErrRecoveryRequired
	}
	canonical, _ := json.Marshal(r)
	if string(canonical) != string(raw) {
		return r, false, ErrRecoveryRequired
	}
	// The acceptance replay returns this record as success and transition
	// evidence gates a launch on it: its directory entry must be durable too.
	if e = durableSyncFile(file, "read:"+p.Receipt.OperationID+".accepted.json"); e != nil || !signed {
		return r, true, e
	}
	return r, true, durableSyncDir(dir, "read:"+p.Receipt.OperationID+".accepted.json")
}
