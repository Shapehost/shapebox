package checkpoint

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

const transitionOwnershipMaxBytes = 65536

// ResumeTransitionProof is an integrity reference to separately authenticated
// host/CP evidence. The privileged caller must verify policy, qualification,
// provenance, exact allowed differences, fencing and fresh execution authority.
// CommandSHA256 is intentionally absent: a command can include this proof's hash
// without creating a self-referential command/proof hash cycle.
type ResumeTransitionProof struct {
	Version                    int    `json:"version"`
	TransitionID               string `json:"transition_id"`
	ManifestSHA256             string `json:"manifest_sha256"`
	PriorOwnershipSHA256       string `json:"prior_ownership_sha256"`
	PriorRevision              int    `json:"prior_revision"`
	SourceNodeGenerationSHA256 string `json:"source_node_generation_sha256"`
	TargetNodeGenerationSHA256 string `json:"target_node_generation_sha256"`
	PolicySHA256               string `json:"policy_sha256"`
	EvidenceSHA256             string `json:"evidence_sha256"`
	OperationID                string `json:"operation_id"`
	AssignmentID               string `json:"assignment_id"`
	AssignmentEpoch            int64  `json:"assignment_epoch"`
	MachineGeneration          int64  `json:"machine_generation"`
}

func transitionHash(domain string, v any) string {
	b, e := json.Marshal(v)
	if e != nil {
		return ""
	}
	h := sha256.Sum256(append([]byte(domain+"\x00"), b...))
	return hex.EncodeToString(h[:])
}

// OwnershipSHA256 does not change existing canonical serialization or hashes.
func OwnershipSHA256(o Ownership) string {
	return transitionHash("agents-cloud/checkpoint-prior-ownership/v1", o)
}
func (p ResumeTransitionProof) SHA256() string {
	return transitionHash("agents-cloud/checkpoint-resume-transition/v1", p)
}
func (p ResumeTransitionProof) ValidFor(m Manifest, prior Ownership, r ResumeIdentity) bool {
	if !m.Valid() || prior.Version != 2 || !prior.ValidFor(m) || prior.Phase != "resume_retryable" || prior.Resume != nil || len(prior.RetiredAttempts) == 0 || len(prior.RetiredAttempts) >= MaxRetiredResumeAttempts {
		return false
	}
	if p.Version != 1 || !ownerID.MatchString(p.TransitionID) || p.ManifestSHA256 != m.SHA256() || p.PriorOwnershipSHA256 != OwnershipSHA256(prior) || p.PriorRevision != prior.Revision || p.SourceNodeGenerationSHA256 != m.Source.NodeGenerationSHA256 || !ownerDigest.MatchString(p.TargetNodeGenerationSHA256) || p.TargetNodeGenerationSHA256 == p.SourceNodeGenerationSHA256 || !ownerDigest.MatchString(p.PolicySHA256) || !ownerDigest.MatchString(p.EvidenceSHA256) {
		return false
	}
	if !ownerID.MatchString(r.OperationID) || !ownerID.MatchString(r.AssignmentID) || !ownerDigest.MatchString(r.CommandSHA256) || r.AssignmentEpoch != 1 || r.MachineGeneration > 1024 || r.MachineGeneration != m.Source.Generation+int64(len(prior.RetiredAttempts))+1 || r.NodeGenerationSHA256 != p.TargetNodeGenerationSHA256 || r.PreviousRetirementSHA256 != prior.RetiredAttempts[len(prior.RetiredAttempts)-1].SHA256() {
		return false
	}
	if p.OperationID != r.OperationID || p.AssignmentID != r.AssignmentID || p.AssignmentEpoch != r.AssignmentEpoch || p.MachineGeneration != r.MachineGeneration || p.TransitionID == r.OperationID {
		return false
	}
	for _, id := range []string{m.Source.StartOperationID, m.Source.SuspendOperationID, m.Source.DiskOwnerOperationID} {
		if r.OperationID == id || p.TransitionID == id {
			return false
		}
	}
	if r.AssignmentID == m.Source.AssignmentID {
		return false
	}
	for _, old := range prior.RetiredAttempts {
		if r.OperationID == old.Resume.OperationID || r.AssignmentID == old.Resume.AssignmentID || p.TransitionID == old.Resume.OperationID {
			return false
		}
	}
	return true
}

// TransitionOwnership is a distinct version-3 claim/fence record. The immutable
// prior chain and transition proof survive every lifecycle update and replay.
// Typed lifecycle methods are required; ordinary legacy readers reject this schema.
// Legacy readers reject this schema; a claim is not permission to launch twice.
type TransitionOwnership struct {
	Version              int                                 `json:"version"`
	CheckpointID         string                              `json:"checkpoint_id"`
	ManifestSHA256       string                              `json:"manifest_sha256"`
	Revision             int                                 `json:"revision"`
	Phase                string                              `json:"phase"`
	PriorOwnership       Ownership                           `json:"prior_ownership"`
	Transition           ResumeTransitionProof               `json:"transition"`
	Resume               ResumeIdentity                      `json:"resume"`
	Runtime              *RuntimeIdentity                    `json:"runtime,omitempty"`
	ResumeExit           *ExitProof                          `json:"resume_exit,omitempty"`
	AmbiguousRetirement  *TransitionAmbiguousRetirement      `json:"ambiguous_retirement,omitempty"`
	UnlaunchedRetirement *TransitionResumeRetirement         `json:"unlaunched_retirement,omitempty"`
	PriorDisposals       []ResumeRetirementDisposalReference `json:"prior_disposals,omitempty"`
	TransitionDisposal   *ResumeRetirementDisposalReference  `json:"transition_disposal,omitempty"`
}

func (o TransitionOwnership) ValidFor(m Manifest) bool {
	return o.validTransitionLifecycle(m)
}
func (o TransitionOwnership) SHA256() string {
	return transitionHash("agents-cloud/checkpoint-transition-ownership/v3", o)
}
func readTransitionOwner(fd int, m Manifest) (TransitionOwnership, bool, error) {
	var out TransitionOwnership
	f, e := openStoreFile(fd, m.CheckpointID+".ownership.json", transitionOwnershipMaxBytes)
	if e != nil {
		return out, false, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, transitionOwnershipMaxBytes+1))
	if e != nil {
		return out, false, e
	}
	var header struct {
		Version int `json:"version"`
	}
	if json.Unmarshal(b, &header) != nil {
		return out, false, ErrRecoveryRequired
	}
	if header.Version != 3 {
		if _, ok, e := readOwnership(fd, m); e != nil || !ok {
			return out, false, ErrRecoveryRequired
		}
		return out, false, nil
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&out) != nil || !out.ValidFor(m) {
		return TransitionOwnership{}, false, ErrRecoveryRequired
	}
	canonical, _ := json.Marshal(out)
	if !bytes.Equal(b, append(canonical, '\n')) {
		return TransitionOwnership{}, false, ErrRecoveryRequired
	}
	return out, true, nil
}
func writeTransitionOwner(fd int, m Manifest, o TransitionOwnership, hook func(string) error) error {
	if !o.ValidFor(m) {
		return ErrInvalid
	}
	b, e := json.Marshal(o)
	if e != nil {
		return e
	}
	if len(b)+1 > transitionOwnershipMaxBytes {
		return ErrInvalid
	}
	b = append(b, '\n')
	var nonce [16]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return e
	}
	name := ".checkpoint-owner-" + hex.EncodeToString(nonce[:])
	n, e := unix.Openat(fd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(n), name)
	defer f.Close()
	defer unix.Unlinkat(fd, name, 0)
	if e = f.Chmod(0600); e != nil {
		return e
	}
	if n, e := durableWriter(f, "transition-temp").Write(b); e != nil {
		return e
	} else if n != len(b) {
		return io.ErrShortWrite
	}
	if e = syncFile(f, "transition-temp"); e != nil {
		return e
	}
	if hook != nil {
		if e = hook("before_rename"); e != nil {
			return e
		}
	}
	if e = namespaceOp("rename", "transition-record", func() error { return unix.Renameat(fd, name, fd, m.CheckpointID+".ownership.json") }); e != nil {
		return e
	}
	if hook != nil {
		if e = hook("after_rename"); e != nil {
			return e
		}
	}
	if e = syncDir(fd, "transition-root"); e != nil {
		return e
	}
	if hook != nil {
		return hook("after_directory_sync")
	}
	return nil
}
func (s *Store) ClaimTransitionResume(ctx context.Context, id, pin string, proof ResumeTransitionProof, identity ResumeIdentity, current Compatibility) (TransitionOwnership, bool, error) {
	return s.claimTransitionResume(ctx, id, pin, proof, identity, current, nil)
}
func (s *Store) claimTransitionResume(ctx context.Context, id, pin string, proof ResumeTransitionProof, identity ResumeIdentity, current Compatibility, hook func(string) error) (TransitionOwnership, bool, error) {
	var out TransitionOwnership
	fresh := false
	err := s.withOwned(ctx, func(fd int) error {
		m, e := verifyLocked(ctx, fd, id, pin)
		if e != nil {
			return e
		}
		if current != m.Compatibility {
			return ErrConflict
		}
		old, found, e := readTransitionOwner(fd, m)
		if e != nil {
			return e
		}
		if found {
			if old.Transition != proof || old.Resume != identity {
				return ErrConflict
			}
			if e = syncDir(fd, "transition-replay-root"); e != nil {
				return e
			}
			out = old
			return nil
		}
		prior, found, e := readOwnership(fd, m)
		if e != nil {
			return e
		}
		if !found || !proof.ValidFor(m, prior, identity) {
			return ErrConflict
		}
		next := TransitionOwnership{Version: 3, CheckpointID: id, ManifestSHA256: pin, Revision: prior.Revision + 1, Phase: "transition_claimed", PriorOwnership: prior, Transition: proof, Resume: identity}
		if e = ctx.Err(); e != nil {
			return e
		}
		if e = writeTransitionOwner(fd, m, next, hook); e != nil {
			return e
		}
		out = next
		fresh = true
		return nil
	})
	return out, fresh, err
}

// LookupTransitionOwnership is a plain read of the current (volatile) transition
// ownership record, like Ownership. It issues no fsync, so its result is not a
// durability statement: a record whose rename or directory fsync was
// interrupted may still be visible here and lost by a power cut. It never
// grants new launch authority. Callers act only through mutating calls
// (ClaimTransitionResume, RecordTransition*, RetireTransition, the collectors),
// which make the record durable before reporting success. Ordinary consumers
// continue to fail closed on version 3.
func (s *Reader) LookupTransitionOwnership(ctx context.Context, id, pin string) (TransitionOwnership, bool, error) {
	var out TransitionOwnership
	found := false
	err := s.withLocked(ctx, func(fd int) error {
		m, e := verifyLocked(ctx, fd, id, pin)
		if e != nil {
			return e
		}
		out, found, e = readTransitionOwner(fd, m)
		return e
	})
	return out, found, err
}
