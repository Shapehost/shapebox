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
	// Status is read-only, so an unread reply leaves nothing to undo: the
	// marker is kept and the same recovery may simply be run again.
	if e := c.post(ctx, "/v1/nodes/qualification/status", map[string]string{"key": v.progress.Key}, &status, true); e != nil {
		return oversizedRetry("qualification status", e)
	}
	if !status.Found {
		return c.recoverUnknownQualificationKey(p, &v, status)
	}
	// Refuse a status reply that cannot be retained, or that contradicts the
	// retained attempt, before any of it is copied into progress. Before,
	// the challenge was committed (and saved) first, and the rest of the
	// reply was checked only afterwards, some of it only by the commit
	// backstop's untyped validation error.
	if d := statusDefect(status, v.progress, v.node); d != "" {
		return &qualificationStatusInvalid{stage: "status", reason: d}
	}
	q := status.Challenge
	var receipt *hostruntime.Receipt
	var otherGeneration *hostruntime.Receipt
	var fence *hostruntime.FenceReceipt
	if v.progress.Started && v.progress.Receipt == nil && v.progress.Fence == nil {
		if v.lookup == nil {
			return errors.New("qualification history lookup required")
		}
		r, found, e := v.lookup(ctx, v.socket, q.ID)
		if e != nil {
			return e
		}
		switch {
		case !found && status.Accepted != nil:
			return &qualificationStatusInvalid{stage: "status", reason: statusAcceptedWithoutReceipt}
		case !found:
			// The fence is a helper mutation: it is requested only for a
			// status reply that passed every check above.
			if v.fence == nil {
				return errors.New("started qualification has no authoritative completed receipt; durable fence required")
			}
			f, e := v.fence(ctx, v.socket, q.ID)
			if e != nil {
				return e
			}
			if !validQualificationFence(f, q.ID) {
				return errors.New("invalid helper fence proof")
			}
			fence = &f
		case otherGenerationReceipt(v.progress, r):
			// The smoke ran on another host generation (the generation
			// changed between the node's probe and the helper's start): a
			// clean receipt for this operation, which proves the helper
			// finished and cleaned up, but which progress cannot hold. It is
			// safe-retirement evidence and is kept in the archive record.
			if status.Accepted != nil {
				return &qualificationStatusInvalid{stage: "status", reason: statusAcceptedWithoutReceipt}
			}
			otherGeneration = &r
		default:
			// A receipt the attempt cannot retain (unverified cleanup, or
			// another operation) blocks retirement. Refuse it before the
			// commit, which would fail validation only after installing it
			// in memory.
			if u := unusableReceipt(v.progress, r); u != nil {
				return u
			}
			if status.Accepted != nil {
				if d := acceptanceRetainable(*status.Accepted, *q, v.progress.Generation, r); d != "" {
					return &qualificationStatusInvalid{stage: "status", reason: d}
				}
			}
			receipt = &r
		}
	}
	// Every part of the reply is consistent: commit it in one step.
	if e := c.commitQualification(p, &v, func() {
		p.Challenge = q
		if receipt != nil {
			p.Receipt = receipt
		}
		if fence != nil {
			p.Fence = fence
		}
		if status.Accepted != nil {
			p.Accepted = status.Accepted
		}
	}); e != nil {
		return e
	}
	if status.RetiredAt == nil {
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
		// Retirement replays exactly for the same retirement key, which
		// progress keeps, so a recovery run again repeats the same request.
		if e := c.post(ctx, "/v1/nodes/qualification/retire", request, &retired, true); e != nil {
			return oversizedRetry("qualification retirement", e)
		}
		status = retired
	}
	// The acknowledgement is checked as a whole before it is copied.
	if d := retirementDefect(status, *q, v.progress); d != "" {
		return &qualificationStatusInvalid{stage: "retirement", reason: d}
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
	if e := c.archiveQualificationWith(p, "explicit_retirement", otherGeneration); e != nil {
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

// qualificationStatusInvalid is the refusal of a status or retirement reply
// that recovery cannot retain: a challenge that fails the challenge rule of
// validateQualification or differs from the retained one, an acceptance that
// fails the acceptance rule or contradicts the retained attempt or the
// helper's evidence, or retirement fields that do not belong to this
// recovery. Nothing of the reply is copied into progress: the commit happens
// only after the whole reply passed, so progress and the recovery marker stay
// as they were, no fence is requested and nothing is retired. The marker
// keeps the node reporting recovery pending; the same recovery may be run
// again once the control plane answers correctly. The reasons are constants,
// never control-plane text. errors.Is matches errInvalidQualificationStatus
// for the status stage.
type qualificationStatusInvalid struct{ stage, reason string }

func (e *qualificationStatusInvalid) Error() string {
	return "qualification recovery refused: control-plane " + e.stage + " reply not retained: " + e.reason + "; progress and recovery marker retained"
}

func (e *qualificationStatusInvalid) Is(target error) bool {
	return target == errInvalidQualificationStatus && e.stage == "status"
}

// QualificationStatusInvalid reports whether err is (or wraps) a refused
// status or retirement reply.
func QualificationStatusInvalid(err error) bool {
	var s *qualificationStatusInvalid
	return errors.As(err, &s)
}

const (
	statusNoChallenge            = "found without a challenge"
	statusChallengeChanged       = "names another challenge than the retained one"
	statusAcceptanceChanged      = "acceptance differs from the retained one"
	statusAcceptedWithoutReceipt = "acceptance without a completed helper receipt for this generation"
	statusAcceptedFenced         = "acceptance contradicts the durable absence fence"
	statusAcceptedNotStarted     = "acceptance of a smoke that never started"
	statusAcceptedFailed         = "acceptance of a receipt that is not qualification evidence"
	statusRetiredOtherKey        = "retired by a different recovery"
	statusRetirementKeyOnly      = "retirement key without retirement time"
	statusRetirementTime         = "invalid retirement time"
	retirementMissing            = "not retired by this recovery"
	retirementLostAcceptance     = "acceptance lost"
)

// statusDefect checks a found status reply against the retained progress
// before any of it is copied: "" when it may be retained, otherwise the first
// defect. An acceptance whose receipt the helper has yet to return (a started
// smoke without a retained receipt) is checked against that receipt once it
// is looked up, again before the commit.
func statusDefect(s qualificationStatus, p qualificationProgress, node string) string {
	q := s.Challenge
	if q == nil {
		return statusNoChallenge
	}
	if d := challengeDefect(*q, node, p.Generation); d != "" {
		return "challenge " + d
	}
	if p.Challenge != nil && !sameQualificationChallenge(*p.Challenge, *q) {
		return statusChallengeChanged
	}
	if a := s.Accepted; a != nil {
		switch {
		case p.Accepted != nil && *p.Accepted != *a:
			return statusAcceptanceChanged
		case p.Fence != nil:
			return statusAcceptedFenced
		case !p.Started:
			return statusAcceptedNotStarted
		case p.Receipt != nil:
			if d := acceptanceRetainable(*a, *q, p.Generation, *p.Receipt); d != "" {
				return d
			}
		default:
			if d := acceptanceDefectDigest(*a, *q, p.Generation, a.ReceiptSHA256); d != "" {
				return "acceptance " + d
			}
		}
	}
	return retirementFieldsDefect(s, p.RetirementKey)
}

// acceptanceRetainable is the acceptance rule of validateQualification for
// acceptance a of receipt r.
func acceptanceRetainable(a qualificationAccepted, q qualificationChallenge, generation string, r hostruntime.Receipt) string {
	if !r.ValidSmokeEvidence() {
		return statusAcceptedFailed
	}
	if d := acceptanceDefect(a, q, generation, r); d != "" {
		return "acceptance " + d
	}
	return ""
}

func retirementFieldsDefect(s qualificationStatus, retirementKey string) string {
	switch {
	case s.RetiredAt == nil && s.RetirementKey != "":
		return statusRetirementKeyOnly
	case s.RetiredAt != nil && s.RetiredAt.IsZero():
		return statusRetirementTime
	case s.RetiredAt != nil && s.RetirementKey != retirementKey:
		return statusRetiredOtherKey
	}
	return ""
}

// retirementDefect checks the acknowledgement of this recovery's retirement
// (or the status reply that already reported it) before it is copied.
func retirementDefect(s qualificationStatus, q qualificationChallenge, p qualificationProgress) string {
	switch {
	case !s.Found || s.Challenge == nil:
		return statusNoChallenge
	case !sameQualificationChallenge(*s.Challenge, q):
		return statusChallengeChanged
	case s.RetiredAt == nil:
		return retirementMissing
	}
	if d := retirementFieldsDefect(s, p.RetirementKey); d != "" {
		return d
	}
	switch a := s.Accepted; {
	case a == nil && p.Accepted != nil:
		return retirementLostAcceptance
	case a != nil && p.Accepted != nil && *a != *p.Accepted:
		return statusAcceptanceChanged
	case a != nil && p.Accepted == nil:
		// A late acceptance the control plane recorded between status and
		// retirement: it must be the acceptance of the retained receipt.
		if p.Receipt == nil {
			return statusAcceptedWithoutReceipt
		}
		if d := acceptanceRetainable(*a, q, p.Generation, *p.Receipt); d != "" {
			return d
		}
	}
	return ""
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
	// OtherGenerationReceipt is the clean receipt of the archived operation
	// that names another host generation than its progress (see
	// otherGenerationReceipt); omitted otherwise.
	OtherGenerationReceipt *hostruntime.Receipt `json:"other_generation_receipt,omitempty"`
}

// Exclusive immutable history precedes clearing progress. A prior identical
// record is replayable; any incomplete or different record blocks advancement.
func (c *Client) archiveQualification(p *qualificationProgress, reason string) error {
	return c.archiveQualificationWith(p, reason, nil)
}

// archiveQualificationWith archives p with, when set, the clean receipt the
// helper journaled for p's operation on another host generation: evidence
// that the operation finished and was cleaned up, which progress itself
// cannot hold. Without it the record is byte-identical to archiveQualification's.
func (c *Client) archiveQualificationWith(p *qualificationProgress, reason string, otherGeneration *hostruntime.Receipt) error {
	if !qualificationHex32.MatchString(p.Key) {
		return errors.New("invalid archive identity")
	}
	data, e := json.Marshal(qualificationArchive{Version: 1, NodeID: c.state.NodeID, Reason: reason, Progress: p, OtherGenerationReceipt: otherGeneration})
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
