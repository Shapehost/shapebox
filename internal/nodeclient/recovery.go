package nodeclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

type QualificationFence func(context.Context, string, string) (hostruntime.FenceReceipt, error)

type QualificationLookup func(context.Context, string, string) (hostruntime.Receipt, bool, error)
type qualificationStatus struct {
	Found         bool                    `json:"found"`
	Challenge     *qualificationChallenge `json:"challenge,omitempty"`
	Accepted      *qualificationAccepted  `json:"accepted,omitempty"`
	RetiredAt     *time.Time              `json:"retired_at,omitempty"`
	RetirementKey string                  `json:"retirement_key,omitempty"`
}

func (c *Client) SetQualificationLookup(lookup QualificationLookup) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.qualificationLookup = lookup
}

func (c *Client) SetQualificationFence(fence QualificationFence) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.qualificationFence = fence
}
func validQualificationFence(f hostruntime.FenceReceipt, id string) bool {
	return f.Valid() && f.OperationID == id
}

// RecoverQualification retires only an exact, safely completed or never-started
// attempt. It does not launch a guest or reuse historical evidence for readiness.
// Like qualify, it holds qualificationMu throughout and mu only for local
// progress changes; control-plane and helper calls run unlocked and commit
// through commitQualification.
func (c *Client) RecoverQualification(ctx context.Context) error {
	c.qualificationMu.Lock()
	defer c.qualificationMu.Unlock()
	c.mu.Lock()
	if c.lock == nil {
		c.mu.Unlock()
		return errors.New("client closed")
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	if e := c.validateQualification(); e != nil {
		c.mu.Unlock()
		return e
	}
	p := c.state.Qualification
	if p == nil {
		c.mu.Unlock()
		return nil
	}
	if p.RetirementKey == "" {
		var b [16]byte
		if _, e := rand.Read(b[:]); e != nil {
			c.mu.Unlock()
			return e
		}
		p.RetirementKey = hex.EncodeToString(b[:])
	}
	c.qualificationEpoch++
	if e := c.save(); e != nil {
		c.mu.Unlock()
		return e
	}
	v := c.qualificationViewLocked(p)
	c.mu.Unlock()
	var status qualificationStatus
	if e := c.post(ctx, "/v1/nodes/qualification/status", map[string]string{"key": v.progress.Key}, &status, true); e != nil {
		return e
	}
	if !status.Found {
		return c.recoverUnknownQualificationKey(p, &v, status)
	}
	if status.Challenge == nil {
		return errInvalidQualificationStatus
	}
	q := status.Challenge
	if q.NodeID != v.node || q.GenerationSHA256 != v.progress.Generation {
		return errors.New("qualification status identity mismatch")
	}
	if v.progress.Challenge != nil && !sameQualificationChallenge(*v.progress.Challenge, *q) {
		return errors.New("qualification challenge changed")
	}
	if e := c.commitQualification(p, &v, func() { p.Challenge = q }); e != nil {
		return e
	}
	if v.progress.Fence != nil && status.Accepted != nil {
		return errors.New("accepted qualification contradicts durable absence fence")
	}
	if v.progress.Started && v.progress.Receipt == nil && v.progress.Fence == nil {
		if v.lookup == nil {
			return errors.New("qualification history lookup required")
		}
		receipt, found, e := v.lookup(ctx, v.socket, q.ID)
		if e != nil {
			return e
		}
		var apply func()
		if !found {
			if status.Accepted != nil {
				return errors.New("accepted qualification has no completed helper receipt; progress retained")
			}
			if v.fence == nil {
				return errors.New("started qualification has no authoritative completed receipt; durable fence required")
			}
			fence, e := v.fence(ctx, v.socket, q.ID)
			if e != nil {
				return e
			}
			if !validQualificationFence(fence, q.ID) {
				return errors.New("invalid helper fence proof")
			}
			apply = func() { p.Fence = &fence }
		} else {
			// A receipt the attempt cannot retain (unverified cleanup, or
			// another operation or generation) blocks retirement. Refuse it
			// before the commit, which would fail validation only after
			// installing it in memory.
			if u := unusableReceipt(v.progress, receipt); u != nil {
				return u
			}
			apply = func() { p.Receipt = &receipt }
		}
		if e = c.commitQualification(p, &v, apply); e != nil {
			return e
		}
	}
	if status.Accepted != nil {
		if v.progress.Accepted != nil && *v.progress.Accepted != *status.Accepted {
			return errors.New("qualification acceptance changed")
		}
		accepted := status.Accepted
		if e := c.commitQualification(p, &v, func() { p.Accepted = accepted }); e != nil {
			return e
		}
	}
	if e := c.commitQualification(p, &v, func() {}); e != nil {
		return e
	}
	if status.RetiredAt != nil {
		if status.RetirementKey != v.progress.RetirementKey {
			return errors.New("qualification retired by a different recovery")
		}
	} else {
		if status.RetirementKey != "" {
			return errors.New("invalid retirement status")
		}
		request := map[string]any{"key": v.progress.Key, "retirement_key": v.progress.RetirementKey, "challenge_id": q.ID, "epoch": q.Epoch, "generation_sha256": v.progress.Generation}
		// Decode into fresh copies: decoding into status directly would write
		// through the pointers it shares with committed progress (Challenge,
		// Accepted), outside mu, and would make the checks below compare an
		// object with itself.
		retired := status
		if status.Challenge != nil {
			challenge := *status.Challenge
			retired.Challenge = &challenge
		}
		if status.Accepted != nil {
			accepted := *status.Accepted
			retired.Accepted = &accepted
		}
		if e := c.post(ctx, "/v1/nodes/qualification/retire", request, &retired, true); e != nil {
			return e
		}
		status = retired
	}
	if !status.Found || status.Challenge == nil || !sameQualificationChallenge(*status.Challenge, *q) || status.RetiredAt == nil || status.RetiredAt.IsZero() || status.RetirementKey != v.progress.RetirementKey {
		return errors.New("invalid retirement acknowledgement")
	}
	if status.Accepted != nil {
		if v.progress.Accepted != nil && *v.progress.Accepted != *status.Accepted {
			return errors.New("retirement changed acceptance")
		}
	} else if v.progress.Accepted != nil {
		return errors.New("retirement lost acceptance")
	}
	if e := c.commitQualification(p, &v, func() {
		if status.Accepted != nil {
			p.Accepted = status.Accepted
		}
		p.Retirement = &status
	}); e != nil {
		return e
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state.Qualification != p || c.qualificationEpoch != v.epoch || c.state.NodeID != v.node {
		return errStateChanged
	}
	if e := c.archiveQualification(p, "explicit_retirement"); e != nil {
		return e
	}
	c.state.Qualification = nil
	c.qualificationEpoch++
	if e := c.save(); e != nil {
		c.state.Qualification = p
		return e
	}
	return nil
}

// errQualificationKeyUnknown is the typed end of recovery for progress that
// holds only a request key the control plane has no qualification for (the
// 1,024-challenge cap, a stale heartbeat, another pending challenge or a
// generation conflict refused it before a row existed). Nothing was issued, so
// nothing is retired or archived. Recovery clears its own retirement marker,
// which it set before asking, and keeps the key: the automatic path then
// repeats the same idempotent challenge request, so the original refusal is
// reported again and a challenge issued later for the key, even one delayed
// from an earlier request, is the one the node runs. The marker is safe to
// clear because no retirement was ever sent with it: retirement needs a
// committed challenge, and key-only progress has none. Before this, recovery
// stopped with "absence is unresolved" and kept the marker, so every later
// heartbeat reported recovery pending without asking for the challenge again,
// and no later recovery or generation change cleared it.
var errQualificationKeyUnknown = &qualificationKeyUnknown{}

type qualificationKeyUnknown struct{}

func (e *qualificationKeyUnknown) Error() string {
	return "qualification recovery: control plane has no qualification for the request key; nothing retired, recovery marker cleared; the next heartbeat repeats the challenge request for the same key"
}

// QualificationKeyUnknown reports whether err is (or wraps) the end of a
// recovery whose request key the control plane does not know.
func QualificationKeyUnknown(err error) bool {
	var u *qualificationKeyUnknown
	return errors.As(err, &u)
}

// qualificationRecordMissing is a recovery refusal: the control plane has no
// qualification for the request key, but progress retains a challenge it
// issued for that key (and possibly a started smoke, receipt or acceptance).
// The control plane never deletes qualification rows, so this means another
// or restored control-plane database, and absence proves nothing about the
// retained attempt. Progress and the recovery marker are kept unchanged; the
// heartbeat reports recovery pending with the retained condition.
type qualificationRecordMissing struct{ challenge string }

func (e *qualificationRecordMissing) Error() string {
	return "qualification recovery refused: control plane has no record of retained challenge " + e.challenge + "; progress and recovery marker retained; control-plane inspection required"
}

// QualificationRecordMissing reports whether err is (or wraps) the refusal
// to recover a retained challenge the control plane has no record of.
func QualificationRecordMissing(err error) bool {
	var m *qualificationRecordMissing
	return errors.As(err, &m)
}

// errInvalidQualificationStatus is a status reply that is neither a found
// challenge nor a plain absence. Progress and the marker are kept.
var errInvalidQualificationStatus = errors.New("invalid qualification status reply; progress retained")

// recoverUnknownQualificationKey ends recovery for a status reply without a
// row (status.Found is false).
func (c *Client) recoverUnknownQualificationKey(p *qualificationProgress, v *qualificationView, status qualificationStatus) error {
	if status.Challenge != nil || status.Accepted != nil || status.RetiredAt != nil || status.RetirementKey != "" {
		return errInvalidQualificationStatus
	}
	if q := v.progress.Challenge; q != nil {
		return &qualificationRecordMissing{challenge: q.ID}
	}
	// Validation ties started, receipt, fence and acceptance to a challenge,
	// and refuses a retirement acknowledgement without the marker, so the
	// commit refuses any other key-only progress unchanged.
	if e := c.commitQualification(p, v, func() { p.RetirementKey = "" }); e != nil {
		return e
	}
	return errQualificationKeyUnknown
}

// recoveryPending is errQualificationRecoveryPending with the condition of the
// retained progress, in the order qualify itself reports it, so that the
// recovery marker does not hide why recovery was needed. It is derived from
// durable progress, so a restart reports the same detail.
func recoveryPending(p *qualificationProgress, generation string, now time.Time) error {
	return &qualificationRecoveryRequired{reason: errQualificationRecoveryPending.reason, detail: retainedQualificationCondition(p, generation, now)}
}

func retainedQualificationCondition(p *qualificationProgress, generation string, now time.Time) string {
	q := p.Challenge
	switch {
	case q == nil:
		return "no challenge retained for the request key"
	case p.Generation != generation && p.Started && p.Receipt == nil:
		return errQualificationPreviousUnsolved.reason
	case p.Accepted != nil:
		// qualify binds or archives accepted progress before its expiry and
		// receipt checks, so it never reports an accepted attempt as expired
		// or failed: an acceptance whose challenge has since expired, or
		// whose receipt an earlier control plane accepted without the
		// current qualification evidence, is still an accepted attempt.
		return "accepted qualification retained"
	case !now.Before(q.ExpiresAt):
		return errQualificationExpired.reason
	case p.Started && p.Receipt == nil && p.Fence != nil:
		return "started smoke fenced as absent"
	case p.Started && p.Receipt == nil:
		return "started smoke has no retained receipt"
	case p.Receipt != nil && !p.Receipt.ValidQualificationEvidence():
		return errQualificationSmokeFailed.reason
	case p.Receipt != nil:
		return "retained receipt not accepted"
	}
	return "challenge retained, smoke not started"
}

type qualificationArchive struct {
	Version  int                    `json:"version"`
	NodeID   string                 `json:"node_id"`
	Reason   string                 `json:"reason"`
	Progress *qualificationProgress `json:"progress"`
}

// Exclusive immutable history precedes clearing progress. A prior identical
// record is replayable; any incomplete or different record blocks advancement.
func (c *Client) archiveQualification(p *qualificationProgress, reason string) error {
	if !qualificationHex32.MatchString(p.Key) {
		return errors.New("invalid archive identity")
	}
	data, e := json.Marshal(qualificationArchive{1, c.state.NodeID, reason, p})
	if e != nil {
		return e
	}
	if len(data) > 65536 {
		return errors.New("qualification archive exceeds bound")
	}
	dir := filepath.Join(c.cfg.StateDirectory, "qualification-history")
	created := false
	if e = os.Mkdir(dir, 0700); e == nil {
		created = true
	} else if !os.IsExist(e) {
		return e
	}
	st, e := os.Lstat(dir)
	if e != nil {
		return e
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm() != 0700 || !ok || owner.Uid != uint32(os.Geteuid()) {
		return errors.New("unsafe qualification history directory")
	}
	if created {
		if e = syncQualificationDir(c.cfg.StateDirectory); e != nil {
			return e
		}
	}
	entries, e := os.ReadDir(dir)
	if e != nil {
		return e
	}
	if len(entries) > 1024 {
		return errors.New("qualification history retention required")
	}
	name := filepath.Join(dir, p.Key+".json")
	if _, e := os.Lstat(name); os.IsNotExist(e) && len(entries) >= 1024 {
		return errors.New("qualification history retention required")
	}
	fd, e := syscall.Open(name, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if os.IsExist(e) {
		fd, e = syscall.Open(name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if e != nil {
			return e
		}
		f := os.NewFile(uintptr(fd), name)
		defer f.Close()
		st, e := f.Stat()
		if e != nil {
			return e
		}
		owner, ok := st.Sys().(*syscall.Stat_t)
		if !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || !ok || owner.Uid != uint32(os.Geteuid()) || st.Size() > 65536 {
			return errors.New("unsafe qualification history record")
		}
		existing, e := io.ReadAll(io.LimitReader(f, 65537))
		if e != nil {
			return e
		}
		if !bytes.Equal(existing, data) {
			return errors.New("qualification history collision; retained for inspection")
		}
		if e = f.Sync(); e != nil {
			return e
		}
		return syncQualificationDir(dir)
	}
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), name)
	if _, e = f.Write(data); e != nil {
		f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	return syncQualificationDir(dir)
}
func syncQualificationDir(path string) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}

func sameQualificationChallenge(a, b qualificationChallenge) bool {
	return a.ID == b.ID && a.NodeID == b.NodeID && a.Epoch == b.Epoch && a.GenerationSHA256 == b.GenerationSHA256 && a.IssuedAt.Equal(b.IssuedAt) && a.ExpiresAt.Equal(b.ExpiresAt)
}
