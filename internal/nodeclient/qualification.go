package nodeclient

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"regexp"
	"time"
)

// QualificationDeferred means the authenticated heartbeat was acknowledged, but
// qualification is unavailable. Cleanup reconciliation may continue; this does
// not grant launch authority or discard retained qualification evidence.
type QualificationDeferred struct{ cause error }

func (e *QualificationDeferred) Error() string {
	return "heartbeat accepted; qualification unavailable"
}
func (e *QualificationDeferred) Unwrap() error { return e.cause }
func HeartbeatAccepted(err error) bool {
	var deferred *QualificationDeferred
	return errors.As(err, &deferred)
}

// qualificationRecoveryRequired marks retained qualification progress that
// only explicit recovery (`node-agent qualification-recover`, RecoverQualification)
// may advance: the automatic path never reruns, replaces or discards it. It is a
// local, durable condition rather than a fault of this process, so a restart
// meets it again unchanged. The service therefore keeps heartbeating (the
// control plane withholds readiness, and revocation still stops it) instead of
// exiting into a crash loop that ends at the unit's start limit.
type qualificationRecoveryRequired struct{ reason string }

func (e *qualificationRecoveryRequired) Error() string { return e.reason }

// QualificationRecoveryRequired reports whether err is (or wraps) retained
// qualification progress that waits for explicit recovery.
func QualificationRecoveryRequired(err error) bool {
	var r *qualificationRecoveryRequired
	return errors.As(err, &r)
}

var (
	errQualificationExpired          = &qualificationRecoveryRequired{"qualification challenge expired; retained progress requires recovery"}
	errQualificationSmokeFailed      = &qualificationRecoveryRequired{"qualification smoke failed; retained receipt requires recovery"}
	errQualificationRecoveryPending  = &qualificationRecoveryRequired{"qualification recovery pending; explicit recovery required"}
	errQualificationPreviousUnsolved = &qualificationRecoveryRequired{"unresolved qualification on previous generation; recovery required"}
)

func qualificationHeartbeatError(err error) error {
	if Retryable(err) || QualificationRecoveryRequired(err) {
		return &QualificationDeferred{cause: err}
	}
	return err
}

type GenerationProbe func(context.Context, string) (hostruntime.GenerationObservation, error)
type QualificationSmoke func(context.Context, string, string) (hostruntime.Receipt, error)
type qualificationChallenge struct {
	ID               string    `json:"id"`
	NodeID           string    `json:"node_id"`
	Epoch            int64     `json:"epoch"`
	GenerationSHA256 string    `json:"generation_sha256"`
	IssuedAt         time.Time `json:"issued_at"`
	ExpiresAt        time.Time `json:"expires_at"`
}
type qualificationAccepted struct {
	ChallengeID      string    `json:"challenge_id"`
	Epoch            int64     `json:"epoch"`
	GenerationSHA256 string    `json:"generation_sha256"`
	ReceiptSHA256    string    `json:"receipt_sha256"`
	AcceptedAt       time.Time `json:"accepted_at"`
	ValidUntil       time.Time `json:"valid_until"`
	Scope            string    `json:"scope"`
	Ready            bool      `json:"ready"`
}
type qualificationProgress struct {
	ProvenanceSHA256      string                    `json:"provenance_sha256,omitempty"`
	ProvenanceUnavailable bool                      `json:"provenance_unavailable,omitempty"`
	Fence                 *hostruntime.FenceReceipt `json:"fence,omitempty"`
	RetirementKey         string                    `json:"retirement_key,omitempty"`
	Retirement            *qualificationStatus      `json:"retirement,omitempty"`
	Key                   string                    `json:"key"`
	Generation            string                    `json:"generation"`
	Challenge             *qualificationChallenge   `json:"challenge,omitempty"`
	Started               bool                      `json:"started"`
	Receipt               *hostruntime.Receipt      `json:"receipt,omitempty"`
	Accepted              *qualificationAccepted    `json:"accepted,omitempty"`
}

var qualificationHex32 = regexp.MustCompile(`^[0-9a-f]{32}$`)
var qualificationHex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (c *Client) SetQualificationHelpers(g GenerationProbe, s QualificationSmoke) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.generationProbe = g
	c.qualificationSmoke = s
}
func receiptDigest(r hostruntime.Receipt) string {
	b, _ := json.Marshal(r)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func (c *Client) validateQualification() error {
	p := c.state.Qualification
	if p == nil {
		return nil
	}
	bad := errors.New("invalid persisted qualification progress")
	if (p.ProvenanceSHA256 != "" && (!qualificationHex64.MatchString(p.ProvenanceSHA256) || p.ProvenanceUnavailable)) || ((p.ProvenanceSHA256 != "" || p.ProvenanceUnavailable) && p.Accepted == nil) {
		return bad
	}
	if !qualificationHex32.MatchString(p.Key) || !qualificationHex64.MatchString(p.Generation) {
		return bad
	}
	if p.RetirementKey != "" && !qualificationHex32.MatchString(p.RetirementKey) {
		return bad
	}
	if p.Retirement != nil && (p.RetirementKey == "" || p.Retirement.RetirementKey != p.RetirementKey || p.Retirement.RetiredAt == nil) {
		return bad
	}
	q := p.Challenge
	if q == nil {
		if p.Started || p.Receipt != nil || p.Accepted != nil || p.Fence != nil {
			return bad
		}
		return nil
	}
	if !qualificationHex32.MatchString(q.ID) || q.NodeID != c.state.NodeID || q.Epoch < 1 || q.GenerationSHA256 != p.Generation || q.IssuedAt.IsZero() || !q.ExpiresAt.After(q.IssuedAt) || q.ExpiresAt.Sub(q.IssuedAt) > 6*time.Minute {
		return bad
	}
	if p.Fence != nil {
		if !p.Started || p.Receipt != nil || p.Accepted != nil || p.RetirementKey == "" || !validQualificationFence(*p.Fence, q.ID) {
			return bad
		}
	}
	if p.Receipt != nil {
		r := p.Receipt
		if !p.Started || r.OperationID != q.ID || r.GenerationSHA256 != p.Generation || !r.Evidence.CleanupVerified {
			return bad
		}
	}
	if a := p.Accepted; a != nil {
		if p.Receipt == nil || !p.Receipt.ValidSmokeEvidence() || a.ChallengeID != q.ID || a.Epoch != q.Epoch || a.GenerationSHA256 != p.Generation || a.ReceiptSHA256 != receiptDigest(*p.Receipt) || a.Scope != "linux_smoke_only" || a.Ready || a.AcceptedAt.IsZero() || !a.ValidUntil.After(a.AcceptedAt) || a.ValidUntil.Sub(a.AcceptedAt) > 16*time.Minute {
			return bad
		}
	}
	return nil
}

// qualificationView is what unlocked qualification work reads: a shallow copy
// of the installed progress taken under mu, the epoch it was taken at, and the
// hooks and identity in force then. Committed progress is never mutated through
// its pointer fields (they are replaced), so the copy is safe to read unlocked.
type qualificationView struct {
	progress         qualificationProgress
	epoch            uint64
	node, socket     string
	smoke            QualificationSmoke
	lookup           QualificationLookup
	fence            QualificationFence
	provenanceLookup QualificationProvenanceLookup
	provenanceBind   QualificationProvenanceBind
}

func (c *Client) qualificationViewLocked(p *qualificationProgress) qualificationView {
	return qualificationView{progress: *p, epoch: c.qualificationEpoch, node: c.state.NodeID, socket: c.cfg.HelperSocket, smoke: c.qualificationSmoke, lookup: c.qualificationLookup, fence: c.qualificationFence, provenanceLookup: c.qualificationProvenanceLookup, provenanceBind: c.qualificationProvenanceBind}
}

// commitQualification applies the result of unlocked work to p under mu, then
// validates and saves, exactly as the former locked sequence did. It applies
// nothing and returns errStateChanged if p is no longer the installed progress,
// another commit happened since v was taken, or the node identity changed. On
// success v is refreshed.
func (c *Client) commitQualification(p *qualificationProgress, v *qualificationView, apply func()) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state.Qualification != p || c.qualificationEpoch != v.epoch || c.state.NodeID != v.node {
		return errStateChanged
	}
	apply()
	c.qualificationEpoch++
	*v = c.qualificationViewLocked(p)
	if e := c.validateQualification(); e != nil {
		return e
	}
	return c.save()
}

// qualify advances qualification for one accepted heartbeat. It holds
// qualificationMu throughout, so renewals never overlap, and mu only for local
// progress changes: the challenge request, the smoke microVM, the result
// submission and provenance binding all run unlocked and commit through
// commitQualification.
func (c *Client) qualify(ctx context.Context, generation string, current bool) error {
	c.qualificationMu.Lock()
	defer c.qualificationMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 150*time.Second)
	defer cancel()
	c.mu.Lock()
	p, bindOnly, err := c.prepareQualificationLocked(generation, current)
	var v qualificationView
	if err == nil {
		v = c.qualificationViewLocked(p)
	}
	c.mu.Unlock()
	if err != nil {
		return err
	}
	if bindOnly {
		return c.bindQualificationProvenance(ctx, p)
	}
	if v.progress.Challenge == nil {
		var q qualificationChallenge
		if e := c.post(ctx, "/v1/nodes/qualification/challenge", map[string]string{"key": v.progress.Key, "generation_sha256": generation}, &q, true); e != nil {
			return e
		}
		if e := c.commitQualification(p, &v, func() { p.Challenge = &q }); e != nil {
			return e
		}
	}
	if !time.Now().Before(v.progress.Challenge.ExpiresAt) {
		return errQualificationExpired
	}
	if v.progress.Receipt == nil {
		if v.smoke == nil {
			return &RequestError{Retryable: true}
		}
		// Started is durable before the microVM runs.
		if e := c.commitQualification(p, &v, func() { p.Started = true }); e != nil {
			return e
		}
		r, e := v.smoke(ctx, v.socket, v.progress.Challenge.ID)
		if e != nil {
			return &RequestError{Retryable: true}
		}
		// A clean failed receipt is retained and is never replaced by another attempt.
		if e := c.commitQualification(p, &v, func() { p.Receipt = &r }); e != nil {
			return e
		}
	}
	if !v.progress.Receipt.ValidQualificationEvidence() {
		return errQualificationSmokeFailed
	}
	var a qualificationAccepted
	if e := c.post(ctx, "/v1/nodes/qualification/result", v.progress.Receipt, &a, true); e != nil {
		return e
	}
	if e := c.commitQualification(p, &v, func() { p.Accepted = &a }); e != nil {
		return e
	}
	return c.bindQualificationProvenance(ctx, p)
}

// prepareQualificationLocked performs the local-only part of qualify under mu:
// validation, archiving superseded progress and creating new progress. It
// returns the progress to advance, and bindOnly when current accepted progress
// needs only its provenance binding.
func (c *Client) prepareQualificationLocked(generation string, current bool) (*qualificationProgress, bool, error) {
	if e := c.validateQualification(); e != nil {
		return nil, false, e
	}
	p := c.state.Qualification
	if p != nil && p.RetirementKey != "" {
		return nil, false, errQualificationRecoveryPending
	}
	if p != nil {
		if p.Generation != generation {
			if p.Started && p.Receipt == nil {
				return nil, false, errQualificationPreviousUnsolved
			}
			if e := c.archiveQualification(p, "generation_changed"); e != nil {
				return nil, false, e
			}
			c.state.Qualification = nil
			c.qualificationEpoch++
			if e := c.save(); e != nil {
				c.state.Qualification = p
				return nil, false, e
			}
			p = nil
		} else if p.Accepted != nil {
			if current && time.Now().Add(time.Minute).Before(p.Accepted.ValidUntil) {
				return p, true, nil
			}
			if e := c.archiveQualification(p, "accepted_renewal"); e != nil {
				return nil, false, e
			}
			c.state.Qualification = nil
			c.qualificationEpoch++
			if e := c.save(); e != nil {
				c.state.Qualification = p
				return nil, false, e
			}
			p = nil
		}
	}
	if p == nil {
		var key [16]byte
		if _, e := rand.Read(key[:]); e != nil {
			return nil, false, e
		}
		p = &qualificationProgress{Key: hex.EncodeToString(key[:]), Generation: generation}
		c.state.Qualification = p
		c.qualificationEpoch++
		if e := c.save(); e != nil {
			return nil, false, e
		}
	}
	return p, false, nil
}
