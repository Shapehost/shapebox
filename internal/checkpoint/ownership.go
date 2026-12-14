package checkpoint

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"time"

	"golang.org/x/sys/unix"
)

var ownerID = regexp.MustCompile(`^[0-9a-f]{32}$`)
var ownerDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// RuntimeIdentity refers to a process incarnation, never just a reusable PID.
// The caller must obtain this identity from the owned runtime journal/pidfd.
type RuntimeIdentity struct {
	OperationID   string `json:"operation_id"`
	CommandSHA256 string `json:"command_sha256"`
	HostBootID    string `json:"host_boot_id"`
	PID           int    `json:"pid"`
	StartTicks    uint64 `json:"start_ticks"`
	CgroupDevice  uint64 `json:"cgroup_device"`
	CgroupInode   uint64 `json:"cgroup_inode"`
}

// ExitProof is a durable reference to executor evidence of exact process exit
// and resource drain. This store authenticates identity/ordering, not liveness:
// a future privileged executor must verify the referenced receipt before calling.
type ExitProof struct {
	Runtime       RuntimeIdentity `json:"runtime"`
	ReceiptSHA256 string          `json:"receipt_sha256"`
	ExitedAt      time.Time       `json:"exited_at"`
}

type ResumeIdentity struct {
	PreviousRetirementSHA256 string `json:"previous_retirement_sha256,omitempty"`
	OperationID              string `json:"operation_id"`
	CommandSHA256            string `json:"command_sha256"`
	MachineGeneration        int64  `json:"machine_generation"`
	AssignmentID             string `json:"assignment_id"`
	AssignmentEpoch          int64  `json:"assignment_epoch"`
	NodeGenerationSHA256     string `json:"node_generation_sha256"`
}

type Ownership struct {
	Relinquishment  *Relinquishment              `json:"relinquishment,omitempty"`
	RetiredAttempts []UnlaunchedResumeRetirement `json:"retired_attempts,omitempty"`
	Version         int                          `json:"version"`
	CheckpointID    string                       `json:"checkpoint_id"`
	ManifestSHA256  string                       `json:"manifest_sha256"`
	Revision        int                          `json:"revision"`
	Phase           string                       `json:"phase"`
	SourceExit      *ExitProof                   `json:"source_exit,omitempty"`
	Resume          *ResumeIdentity              `json:"resume,omitempty"`
	Runtime         *RuntimeIdentity             `json:"runtime,omitempty"`
	ResumeExit      *ExitProof                   `json:"resume_exit,omitempty"`
}

func runtimeValid(r RuntimeIdentity, m Manifest, operation, command string) bool {
	return r.OperationID == operation && r.CommandSHA256 == command && r.HostBootID == m.Compatibility.HostBootID && r.PID > 1 && r.StartTicks > 0 && r.CgroupDevice > 0 && r.CgroupInode > 0
}
func exitValid(e *ExitProof, m Manifest, operation, command string) bool {
	return e != nil && runtimeValid(e.Runtime, m, operation, command) && ownerDigest.MatchString(e.ReceiptSHA256) && !e.ExitedAt.IsZero() && !e.ExitedAt.Before(m.CreatedAt)
}
func resumeValid(r *ResumeIdentity, m Manifest) bool {
	return r != nil && r.PreviousRetirementSHA256 == "" && ownerID.MatchString(r.OperationID) &&
		r.OperationID != m.Source.StartOperationID && r.OperationID != m.Source.DiskOwnerOperationID && r.OperationID != m.Source.SuspendOperationID &&
		ownerDigest.MatchString(r.CommandSHA256) && r.MachineGeneration <= 1024 && r.MachineGeneration > m.Source.Generation && r.MachineGeneration-m.Source.Generation == 1 && ownerID.MatchString(r.AssignmentID) && r.AssignmentID != m.Source.AssignmentID && r.AssignmentEpoch == 1 && r.NodeGenerationSHA256 == m.Source.NodeGenerationSHA256
}

func (o Ownership) valid(m Manifest) bool {
	if o.Version == 4 || o.Relinquishment != nil {
		return o.validRelinquished(m)
	}
	if o.Version == 2 {
		return o.validRetryOwnership(m)
	}
	if len(o.RetiredAttempts) != 0 {
		return false
	}
	if o.Version != 1 || o.CheckpointID != m.CheckpointID || o.ManifestSHA256 != m.SHA256() || o.Revision < 1 || o.Revision > 5 || !exitValid(o.SourceExit, m, m.Source.StartOperationID, m.Source.StartCommandSHA256) {
		return false
	}
	if o.Resume == nil {
		return (o.Phase == "source_exited" && o.Revision == 1 || o.Phase == "retired" && o.Revision == 2) && o.Runtime == nil && o.ResumeExit == nil
	}
	if !resumeValid(o.Resume, m) {
		return false
	}
	switch o.Phase {
	case "resume_claimed":
		return o.Revision == 2 && o.Runtime == nil && o.ResumeExit == nil
	case "resume_running":
		return o.Revision == 3 && o.Runtime != nil && runtimeValid(*o.Runtime, m, o.Resume.OperationID, o.Resume.CommandSHA256) && o.ResumeExit == nil
	case "resume_exited", "retired":
		if !exitValid(o.ResumeExit, m, o.Resume.OperationID, o.Resume.CommandSHA256) || o.ResumeExit.ExitedAt.Before(o.SourceExit.ExitedAt) {
			return false
		}
		if o.Runtime != nil && *o.Runtime != o.ResumeExit.Runtime {
			return false
		}
		n := 3
		if o.Runtime != nil {
			n = 4
		}
		if o.Phase == "retired" {
			n++
		}
		return o.Revision == n
	}
	return false
}

func readOwnership(fd int, m Manifest) (Ownership, bool, error) {
	var o Ownership
	f, err := unix.Openat(fd, m.CheckpointID+".ownership.json", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		return o, false, nil
	}
	if err != nil {
		return o, false, err
	}
	file := os.NewFile(uintptr(f), "checkpoint-ownership")
	defer file.Close()
	var st unix.Stat_t
	if unix.Fstat(f, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Size > ownershipMaxBytes {
		return o, false, ErrRecoveryRequired
	}
	b, err := io.ReadAll(io.LimitReader(file, ownershipMaxBytes+1))
	if err != nil {
		return o, false, err
	}
	if o, err = decodeOwnership(b, m); err != nil {
		return Ownership{}, false, err
	}
	return o, true, nil
}

// decodeOwnership accepts exactly the record bytes writeOwnership writes for
// m. The caller has checked the file's type, mode, owner and link count.
func decodeOwnership(b []byte, m Manifest) (Ownership, error) {
	var o Ownership
	if len(b) > ownershipMaxBytes {
		return Ownership{}, ErrRecoveryRequired
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&o) != nil || !o.valid(m) || (o.Version == 1 && len(b) > 16384) {
		return Ownership{}, ErrRecoveryRequired
	}
	want, _ := json.Marshal(o)
	if !bytes.Equal(b, append(want, '\n')) {
		return Ownership{}, ErrRecoveryRequired
	}
	return o, nil
}

func writeOwnership(fd int, m Manifest, o Ownership) error {
	if !o.valid(m) {
		return ErrInvalid
	}
	var random [16]byte
	if _, e := rand.Read(random[:]); e != nil {
		return e
	}
	name := ".checkpoint-owner-" + hex.EncodeToString(random[:])
	f, e := unix.Openat(fd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return e
	}
	file := os.NewFile(uintptr(f), "checkpoint-ownership-write")
	defer file.Close()
	defer unix.Unlinkat(fd, name, 0)
	if e = file.Chmod(0600); e != nil {
		return e
	}
	b, e := json.Marshal(o)
	if e != nil {
		return e
	}
	if len(b)+1 > ownershipMaxBytes {
		return ErrInvalid
	}
	b = append(b, '\n')
	if n, err := durableWriter(file, "owner-temp").Write(b); err != nil {
		return err
	} else if n != len(b) {
		return io.ErrShortWrite
	}
	if e = syncFile(file, "owner-temp"); e != nil {
		return e
	}
	boundaryFault("owner-temp-synced")
	if e = namespaceOp("rename", "owner-record", func() error { return unix.Renameat(fd, name, fd, m.CheckpointID+".ownership.json") }); e != nil {
		return e
	}
	boundaryFault("owner-renamed")
	// An error here is an ambiguous commit, never permission to launch or retry
	// with a different successor. Reopening must recover the same durable record.
	return syncDir(fd, "owner-root")
}

// replayBarrier is the directory fsync a replay issues before reporting an
// already-renamed record as committed. The record may be visible only in the
// page cache: its writer died before the directory fsync, or that fsync failed
// and Linux may already have dropped the dirty dentry. The record's own bytes
// were fsynced before the rename, so the directory is the only open barrier. A
// failure is returned, never retried here.
func replayBarrier(fd int) error {
	return syncDir(fd, "owner-replay-root")
}

func (s *Reader) Ownership(ctx context.Context, id, pin string) (Ownership, error) {
	var out Ownership
	e := s.withLocked(ctx, func(fd int) error {
		m, e := verifyLocked(ctx, fd, id, pin)
		if e != nil {
			return e
		}
		o, ok, e := readOwnership(fd, m)
		if e != nil {
			return e
		}
		if !ok {
			o = Ownership{Version: 1, CheckpointID: id, ManifestSHA256: pin, Phase: "committed"}
		}
		out = o
		return nil
	})
	return out, e
}

// RecordSourceExit never derives an exit from a stale heartbeat or a missing RPC.
func (s *Store) RecordSourceExit(ctx context.Context, id, pin string, proof ExitProof) (Ownership, error) {
	proof.ExitedAt = proof.ExitedAt.UTC()
	var out Ownership
	e := s.withOwned(ctx, func(fd int) error {
		m, e := verifyLocked(ctx, fd, id, pin)
		if e != nil {
			return e
		}
		if !exitValid(&proof, m, m.Source.StartOperationID, m.Source.StartCommandSHA256) {
			return ErrInvalid
		}
		o, ok, e := readOwnership(fd, m)
		if e != nil {
			return e
		}
		if ok {
			if o.SourceExit == nil || *o.SourceExit != proof {
				return ErrConflict
			}
			if e = replayBarrier(fd); e != nil {
				return e
			}
			out = o
			return nil
		}
		o = Ownership{Version: 1, CheckpointID: id, ManifestSHA256: pin, Revision: 1, Phase: "source_exited", SourceExit: &proof}
		if e = writeOwnership(fd, m, o); e != nil {
			return e
		}
		out = o
		return nil
	})
	return out, e
}

// ClaimResume consumes a checkpoint durably before launch. Fresh=false is only
// a recovery/lookup result: it MUST NOT authorize another process launch.
func (s *Store) ClaimResume(ctx context.Context, id, pin string, identity ResumeIdentity, current Compatibility) (Ownership, bool, error) {
	var out Ownership
	fresh := false
	e := s.withOwned(ctx, func(fd int) error {
		m, e := verifyLocked(ctx, fd, id, pin)
		if e != nil {
			return e
		}
		if current != m.Compatibility {
			return ErrConflict
		}
		o, ok, e := readOwnership(fd, m)
		if e != nil {
			return e
		}
		if !ok || o.Phase == "retired" {
			return ErrRecoveryRequired
		}
		if !resumeValidAfterRetirements(identity, m, o.RetiredAttempts) {
			return ErrConflict
		}
		if o.Resume != nil {
			if *o.Resume != identity {
				return ErrConflict
			}
			if e = replayBarrier(fd); e != nil {
				return e
			}
			out = o
			return nil
		}
		if o.Phase != "source_exited" && o.Phase != "resume_retryable" {
			return ErrRecoveryRequired
		}
		o.Resume = &identity
		o.Phase = "resume_claimed"
		o.Revision++
		if e = writeOwnership(fd, m, o); e != nil {
			return e
		}
		fresh = true
		out = o
		return nil
	})
	return out, fresh, e
}

func (s *Store) RecordResumeRunning(ctx context.Context, id, pin string, identity ResumeIdentity, runtime RuntimeIdentity) (Ownership, error) {
	var out Ownership
	e := s.withOwned(ctx, func(fd int) error {
		m, e := verifyLocked(ctx, fd, id, pin)
		if e != nil {
			return e
		}
		o, ok, e := readOwnership(fd, m)
		if e != nil {
			return e
		}
		if !ok || o.Resume == nil || *o.Resume != identity || !runtimeValid(runtime, m, identity.OperationID, identity.CommandSHA256) {
			return ErrConflict
		}
		if o.Phase == "resume_running" && o.Runtime != nil && *o.Runtime == runtime {
			if e = replayBarrier(fd); e != nil {
				return e
			}
			out = o
			return nil
		}
		if o.Phase != "resume_claimed" {
			return ErrRecoveryRequired
		}
		o.Runtime = &runtime
		o.Phase = "resume_running"
		o.Revision++
		if e = writeOwnership(fd, m, o); e != nil {
			return e
		}
		out = o
		return nil
	})
	return out, e
}

func (s *Store) RecordResumeExit(ctx context.Context, id, pin string, identity ResumeIdentity, proof ExitProof) (Ownership, error) {
	proof.ExitedAt = proof.ExitedAt.UTC()
	var out Ownership
	e := s.withOwned(ctx, func(fd int) error {
		m, e := verifyLocked(ctx, fd, id, pin)
		if e != nil {
			return e
		}
		o, ok, e := readOwnership(fd, m)
		if e != nil {
			return e
		}
		if !ok || o.Resume == nil || *o.Resume != identity || !exitValid(&proof, m, identity.OperationID, identity.CommandSHA256) || proof.ExitedAt.Before(o.SourceExit.ExitedAt) || o.exitPredatesRetirement(proof.ExitedAt) {
			return ErrConflict
		}
		if o.ResumeExit != nil {
			if *o.ResumeExit != proof {
				return ErrConflict
			}
			if e = replayBarrier(fd); e != nil {
				return e
			}
			out = o
			return nil
		}
		if o.Phase != "resume_claimed" && o.Phase != "resume_running" {
			return ErrRecoveryRequired
		}
		if o.Runtime != nil && *o.Runtime != proof.Runtime {
			return ErrConflict
		}
		o.ResumeExit = &proof
		o.Phase = "resume_exited"
		o.Revision++
		if e = writeOwnership(fd, m, o); e != nil {
			return e
		}
		out = o
		return nil
	})
	return out, e
}

// Retire fences future claims and releases the logical execution pin. Artifact
// deletion/GC is deliberately separate and must honor this persisted tombstone.
func (s *Store) Retire(ctx context.Context, id, pin string) (Ownership, error) {
	var out Ownership
	e := s.withOwned(ctx, func(fd int) error {
		m, e := verifyLocked(ctx, fd, id, pin)
		if e != nil {
			return e
		}
		o, ok, e := readOwnership(fd, m)
		if e != nil {
			return e
		}
		if !ok || o.Version != 1 {
			return ErrRecoveryRequired
		}
		if o.Phase == "retired" {
			if e = replayBarrier(fd); e != nil {
				return e
			}
			out = o
			return nil
		}
		if o.Phase != "source_exited" && o.Phase != "resume_exited" {
			return ErrBusy
		}
		o.Phase = "retired"
		o.Revision++
		if e = writeOwnership(fd, m, o); e != nil {
			return e
		}
		out = o
		return nil
	})
	return out, e
}
