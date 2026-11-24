package nodeclient

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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
//
// detail, when set, names the condition of the retained progress behind the
// reason (recoveryPending): a recovery marker must not hide why recovery was
// needed. Is matches on reason alone, so errors.Is(err, sentinel) holds for
// every detail of that sentinel.
type qualificationRecoveryRequired struct{ reason, detail string }

func (e *qualificationRecoveryRequired) Error() string {
	if e.detail == "" {
		return e.reason
	}
	return e.reason + " (" + e.detail + ")"
}

func (e *qualificationRecoveryRequired) Is(target error) bool {
	t, ok := target.(*qualificationRecoveryRequired)
	return ok && t.detail == "" && t.reason == e.reason
}

// QualificationRecoveryRequired reports whether err is (or wraps) retained
// qualification progress that waits for explicit recovery.
func QualificationRecoveryRequired(err error) bool {
	var r *qualificationRecoveryRequired
	return errors.As(err, &r)
}

var (
	errQualificationExpired          = &qualificationRecoveryRequired{reason: "qualification challenge expired; retained progress requires recovery"}
	errQualificationSmokeFailed      = &qualificationRecoveryRequired{reason: "qualification smoke failed; retained receipt requires recovery"}
	errQualificationRecoveryPending  = &qualificationRecoveryRequired{reason: "qualification recovery pending; explicit recovery required"}
	errQualificationPreviousUnsolved = &qualificationRecoveryRequired{reason: "unresolved qualification on previous generation; recovery required"}
)

// qualificationRefused is a non-retryable control-plane refusal of the
// qualification challenge or result request, other than an identity refusal
// (401, 403) or a verified revocation. The request is idempotent (the same
// request key, or the same retained receipt for the same challenge), so the
// automatic path repeats it unchanged at the next heartbeat: a passing
// conflict (another pending challenge, a stale generation report) heals by
// itself, and a lasting one keeps the node Validating until explicit recovery
// or a generation change. A refused result stops being re-sent once its
// challenge expires locally: it then waits as errQualificationExpired. Nothing
// new is launched: a refused challenge has
// no operation ID to run, and a refused result keeps its receipt. A restart
// meets the same refusal, so exiting would only crash-loop the unit.
type qualificationRefused struct {
	stage  string // "challenge" or "result"
	status int
}

func (e *qualificationRefused) Error() string {
	return fmt.Sprintf("qualification %s refused by control plane (HTTP %d)", e.stage, e.status)
}

// QualificationRefused reports whether err is (or wraps) a control-plane
// refusal of the qualification challenge or result request.
func QualificationRefused(err error) bool {
	var r *qualificationRefused
	return errors.As(err, &r)
}

// qualificationRefusal turns a non-retryable, non-identity refusal of one
// qualification request into qualificationRefused; every other error,
// including a revocation, is returned unchanged.
func qualificationRefusal(stage string, err error) error {
	var r *RequestError
	if !errors.As(err, &r) || r.Retryable || r.Status < 400 || r.Status > 499 || r.Status == 401 || r.Status == 403 {
		return err
	}
	return &qualificationRefused{stage: stage, status: r.Status}
}

// qualificationUnusableReceipt is a smoke reply that cannot be retained as
// progress for its attempt: cleanup was not verified, or it names another
// operation or host generation. It is never stored, submitted or archived, so
// persisted progress keeps the started attempt without a receipt. Unverified
// cleanup means a guest or its resources may remain, so the node must not
// look healthy: it stays Validating and runs no further smoke for this
// challenge in this process. The helper itself refuses to journal such a
// receipt (hostruntime.ErrRecoveryRequired, answered as a retryable 409) and
// then refuses every smoke and lookup until its journal is resolved, so this
// reply means a helper outside that contract. Explicit recovery refuses the
// same receipt, and a generation change leaves the started attempt as
// errQualificationPreviousUnsolved, so only host inspection moves it on.
type qualificationUnusableReceipt struct {
	challenge string
	reason    string
}

func (e *qualificationUnusableReceipt) Error() string {
	return "qualification smoke receipt for operation " + e.challenge + " not retained: " + e.reason
}

// QualificationReceiptUnusable reports whether err is (or wraps) a smoke reply
// that could not be retained for its attempt.
func QualificationReceiptUnusable(err error) bool {
	var r *qualificationUnusableReceipt
	return errors.As(err, &r)
}

const (
	unusableCleanupUnverified = "cleanup unverified; host inspection required"
	unusableMismatch          = "receipt names another operation or host generation; host inspection required"
)

// unusableReceipt applies the receipt rule of validateQualification before the
// receipt is committed: committing it would fail validation and leave the
// in-memory progress invalid, which made every later heartbeat fatal.
func unusableReceipt(p qualificationProgress, r hostruntime.Receipt) *qualificationUnusableReceipt {
	switch {
	case r.OperationID != p.Challenge.ID || r.GenerationSHA256 != p.Generation:
		return &qualificationUnusableReceipt{challenge: p.Challenge.ID, reason: unusableMismatch}
	case !r.Evidence.CleanupVerified:
		return &qualificationUnusableReceipt{challenge: p.Challenge.ID, reason: unusableCleanupUnverified}
	}
	return nil
}

// qualificationMalformedChallenge is a challenge reply that cannot be retained
// as progress: a 200 reply over the response bound or one that does not
// decode, or one that fails the challenge rule of
// validateQualification (another node or host generation, an invalid ID or
// epoch, or an invalid validity window). It is refused before the commit and
// never stored, so persisted progress keeps only its request key and nothing
// runs: no smoke is started without a retained challenge. The challenge is
// idempotent for the key, so the automatic path repeats the same request at
// the next heartbeat, like qualificationRefused. A control plane corrected
// while the challenge it issued for the key is unexpired (five minutes after
// issue) heals with no operator step; after that it refuses the expired key
// (409, qualificationRefused), which only explicit recovery retires. A
// generation change archives the key-only progress and starts fresh, and
// otherwise the node stays Validating. Before this check, the reply was
// installed in memory and then refused by validation: the heartbeat was
// fatal, a later save of any other state could persist the malformed
// challenge (Open then refused the state on every start), and a restart
// received the same reply for the same key.
type qualificationMalformedChallenge struct{ reason string }

func (e *qualificationMalformedChallenge) Error() string {
	return "qualification challenge from control plane not retained: " + e.reason
}

// QualificationChallengeMalformed reports whether err is (or wraps) a
// challenge reply that could not be retained.
func QualificationChallengeMalformed(err error) bool {
	var m *qualificationMalformedChallenge
	return errors.As(err, &m)
}

const (
	malformedUndecodable = "reply undecodable"
	malformedOversized   = "reply over 64 KiB"
	malformedID          = "invalid challenge ID"
	malformedNode        = "names another node"
	malformedEpoch       = "invalid epoch"
	malformedGeneration  = "names another host generation"
	malformedWindow      = "invalid validity window"
)

// challengeDefect is the challenge rule of validateQualification, which uses
// it for persisted progress: "" when q may be retained for node and
// generation, otherwise the first defect.
func challengeDefect(q qualificationChallenge, node, generation string) string {
	switch {
	case !qualificationHex32.MatchString(q.ID):
		return malformedID
	case q.NodeID != node:
		return malformedNode
	case q.Epoch < 1:
		return malformedEpoch
	case q.GenerationSHA256 != generation:
		return malformedGeneration
	case q.IssuedAt.IsZero() || !q.ExpiresAt.After(q.IssuedAt) || q.ExpiresAt.Sub(q.IssuedAt) > 6*time.Minute:
		return malformedWindow
	}
	return ""
}

// qualificationMalformedAcceptance is a reply to the qualification result
// that cannot be retained as the acceptance of the submitted receipt: a 200
// reply over the response bound or one that does not decode, or one that
// fails the acceptance rule of validateQualification (it names another
// challenge, epoch, host generation or receipt, has another scope, claims
// readiness, or has an invalid validity window). It is refused before the
// commit and never stored, so persisted progress keeps the challenge and the
// clean receipt without an acceptance: the node is never qualified on it, and
// nothing new runs. The result request is idempotent for the retained
// receipt, so the automatic path re-sends the same receipt at the next
// heartbeat, like qualificationRefused. A control plane corrected while the
// challenge is unexpired (five minutes after issue) heals with the same key
// and receipt and no operator step. After that the receipt is no longer sent:
// the progress waits as errQualificationExpired, which only explicit recovery
// retires, as for a refused result. A generation change archives the attempt
// and starts fresh. Before this check, the commit backstop already kept the
// reply out of memory and state, but the heartbeat returned the bare
// validation or decode error, which was fatal, and each restart re-sent the
// receipt and met the same reply.
type qualificationMalformedAcceptance struct {
	challenge string
	reason    string
}

func (e *qualificationMalformedAcceptance) Error() string {
	return "qualification acceptance of challenge " + e.challenge + " from control plane not retained: " + e.reason
}

// QualificationAcceptanceMalformed reports whether err is (or wraps) a result
// reply that could not be retained as the acceptance.
func QualificationAcceptanceMalformed(err error) bool {
	var m *qualificationMalformedAcceptance
	return errors.As(err, &m)
}

const (
	malformedAcceptanceChallenge = "names another challenge"
	malformedAcceptanceEpoch     = "names another epoch"
	malformedAcceptanceReceipt   = "names another receipt"
	malformedAcceptanceScope     = "invalid scope"
	malformedAcceptanceReady     = "claims readiness"
)

// acceptanceDefect is the acceptance rule of validateQualification, which uses
// it for persisted progress: "" when a may be retained as the acceptance of
// receipt r for challenge q on generation, otherwise the first defect. The
// shared reasons (host generation, validity window) use the challenge's
// wording; the acceptance window is at most 16 minutes.
func acceptanceDefect(a qualificationAccepted, q qualificationChallenge, generation string, r hostruntime.Receipt) string {
	switch {
	case a.ChallengeID != q.ID:
		return malformedAcceptanceChallenge
	case a.Epoch != q.Epoch:
		return malformedAcceptanceEpoch
	case a.GenerationSHA256 != generation:
		return malformedGeneration
	case a.ReceiptSHA256 != receiptDigest(r):
		return malformedAcceptanceReceipt
	case a.Scope != "linux_smoke_only":
		return malformedAcceptanceScope
	case a.Ready:
		return malformedAcceptanceReady
	case a.AcceptedAt.IsZero() || !a.ValidUntil.After(a.AcceptedAt) || a.ValidUntil.Sub(a.AcceptedAt) > 16*time.Minute:
		return malformedWindow
	}
	return ""
}

func qualificationHeartbeatError(err error) error {
	if Retryable(err) || QualificationRecoveryRequired(err) || QualificationRefused(err) || QualificationReceiptUnusable(err) || QualificationChallengeMalformed(err) || QualificationAcceptanceMalformed(err) {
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
	if challengeDefect(*q, c.state.NodeID, p.Generation) != "" {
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
		if p.Receipt == nil || !p.Receipt.ValidSmokeEvidence() || acceptanceDefect(*a, *q, p.Generation, *p.Receipt) != "" {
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
// another commit happened since v was taken, or the node identity changed. If
// the applied progress fails validation, p is restored and nothing is
// committed: invalid progress left in memory would make every later heartbeat
// fatal, and the next save of any other state would persist it, so that Open
// refused the state on every start. Callers check what they apply before the
// commit (unusableReceipt, challengeDefect, acceptanceDefect), so this is a
// backstop. On success
// v is refreshed.
func (c *Client) commitQualification(p *qualificationProgress, v *qualificationView, apply func()) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state.Qualification != p || c.qualificationEpoch != v.epoch || c.state.NodeID != v.node {
		return errStateChanged
	}
	// apply only replaces fields of p, so the shallow copy restores it.
	before := *p
	apply()
	if e := c.validateQualification(); e != nil {
		*p = before
		return e
	}
	c.qualificationEpoch++
	*v = c.qualificationViewLocked(p)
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
			if errors.Is(e, errInvalidControlPlaneResponse) {
				return &qualificationMalformedChallenge{reason: malformedUndecodable}
			}
			if errors.Is(e, errOversizedControlPlaneResponse) {
				return &qualificationMalformedChallenge{reason: malformedOversized}
			}
			return qualificationRefusal("challenge", e)
		}
		// Refuse a reply that cannot be retained before the commit, which
		// would fail validation only after installing it in memory.
		if d := challengeDefect(q, v.node, v.progress.Generation); d != "" {
			return &qualificationMalformedChallenge{reason: d}
		}
		if e := c.commitQualification(p, &v, func() { p.Challenge = &q }); e != nil {
			return e
		}
	}
	if !time.Now().Before(v.progress.Challenge.ExpiresAt) {
		return errQualificationExpired
	}
	if v.progress.Receipt == nil {
		if u := c.qualificationUnusable; u != nil && u.challenge == v.progress.Challenge.ID {
			return u
		}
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
		if u := unusableReceipt(v.progress, r); u != nil {
			c.qualificationUnusable = u
			return u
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
		if errors.Is(e, errInvalidControlPlaneResponse) {
			return &qualificationMalformedAcceptance{challenge: v.progress.Challenge.ID, reason: malformedUndecodable}
		}
		if errors.Is(e, errOversizedControlPlaneResponse) {
			return &qualificationMalformedAcceptance{challenge: v.progress.Challenge.ID, reason: malformedOversized}
		}
		return qualificationRefusal("result", e)
	}
	// Refuse a reply that cannot be retained before the commit, whose
	// backstop would refuse it only with the fatal validation error.
	if d := acceptanceDefect(a, *v.progress.Challenge, v.progress.Generation, *v.progress.Receipt); d != "" {
		return &qualificationMalformedAcceptance{challenge: v.progress.Challenge.ID, reason: d}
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
		return nil, false, recoveryPending(p, generation, time.Now())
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
