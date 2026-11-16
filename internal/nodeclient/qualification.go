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

var errQualificationExpired = errors.New("qualification challenge expired; retained progress requires recovery")

func qualificationHeartbeatError(err error) error {
	if Retryable(err) || errors.Is(err, errQualificationExpired) {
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
func (c *Client) qualifyLocked(ctx context.Context, generation string, current bool) error {
	ctx, cancel := context.WithTimeout(ctx, 150*time.Second)
	defer cancel()
	if e := c.validateQualification(); e != nil {
		return e
	}
	p := c.state.Qualification
	if p != nil && p.RetirementKey != "" {
		return errors.New("qualification recovery pending; explicit recovery required")
	}
	if p != nil {
		if p.Generation != generation {
			if p.Started && p.Receipt == nil {
				return errors.New("unresolved qualification on previous generation; recovery required")
			}
			if e := c.archiveQualification(p, "generation_changed"); e != nil {
				return e
			}
			c.state.Qualification = nil
			if e := c.save(); e != nil {
				c.state.Qualification = p
				return e
			}
			p = nil
		} else if p.Accepted != nil {
			if current && time.Now().Add(time.Minute).Before(p.Accepted.ValidUntil) {
				return c.bindQualificationProvenanceLocked(ctx, p)
			}
			if e := c.archiveQualification(p, "accepted_renewal"); e != nil {
				return e
			}
			c.state.Qualification = nil
			if e := c.save(); e != nil {
				c.state.Qualification = p
				return e
			}
			p = nil
		}
	}
	if p == nil {
		var key [16]byte
		if _, e := rand.Read(key[:]); e != nil {
			return e
		}
		p = &qualificationProgress{Key: hex.EncodeToString(key[:]), Generation: generation}
		c.state.Qualification = p
		if e := c.save(); e != nil {
			return e
		}
	}
	if p.Challenge == nil {
		var q qualificationChallenge
		if e := c.post(ctx, "/v1/nodes/qualification/challenge", map[string]string{"key": p.Key, "generation_sha256": generation}, &q, true); e != nil {
			return e
		}
		p.Challenge = &q
		if e := c.validateQualification(); e != nil {
			return e
		}
		if e := c.save(); e != nil {
			return e
		}
	}
	if !time.Now().Before(p.Challenge.ExpiresAt) {
		return errQualificationExpired
	}
	if p.Receipt == nil {
		p.Started = true
		if e := c.save(); e != nil {
			return e
		}
		r, e := c.qualificationSmoke(ctx, c.cfg.HelperSocket, p.Challenge.ID)
		if e != nil {
			return &RequestError{Retryable: true}
		}
		// A clean failed receipt is retained and is never replaced by another attempt.
		p.Receipt = &r
		if e := c.validateQualification(); e != nil {
			return e
		}
		if e := c.save(); e != nil {
			return e
		}
	}
	if !p.Receipt.ValidQualificationEvidence() {
		return errors.New("qualification smoke failed; retained receipt requires recovery")
	}
	var a qualificationAccepted
	if e := c.post(ctx, "/v1/nodes/qualification/result", p.Receipt, &a, true); e != nil {
		return e
	}
	p.Accepted = &a
	if e := c.validateQualification(); e != nil {
		return e
	}
	if e := c.save(); e != nil {
		return e
	}
	return c.bindQualificationProvenanceLocked(ctx, p)
}
