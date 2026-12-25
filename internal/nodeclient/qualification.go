package nodeclient

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/shapehost/shapebox/internal/hostruntime"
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
//
// reason, when set, is the node's constant text for a typed control-plane
// refusal it recognizes (qualificationRefusalReason): the history backstop
// and the daily challenge rate of a control plane with row retention
// (docs/cp-qualification-row-retention.md §6 A.1). Both are lasting but
// self-healing: the control plane prunes settled rows and the rate window
// rolls, so the same key's challenge is issued later with no operator step.
type qualificationRefused struct {
	stage  string // "challenge" or "result"
	status int
	reason string
}

func (e *qualificationRefused) Error() string {
	if e.reason != "" {
		return fmt.Sprintf("qualification %s refused by control plane (HTTP %d, %s)", e.stage, e.status, e.reason)
	}
	return fmt.Sprintf("qualification %s refused by control plane (HTTP %d)", e.stage, e.status)
}

// The typed 409 codes of a control plane with qualification row retention
// (A.1), and the node's constant text for each. No other control-plane text
// is ever kept or logged.
const (
	cpQualificationHistoryFull = "qualification_history_full"
	cpQualificationRateLimited = "qualification_rate_limited"

	refusalQualificationHistoryFull = "control-plane qualification history full; see the operator guide, control-plane qualification history"
	refusalQualificationRateLimited = "control-plane qualification challenge rate limit; it clears as the 24-h window rolls"
)

// qualificationRefusalReason recognizes the typed 409 answers of A.1 in a
// refusal body: the node's constant text for an exact known code, otherwise
// "". An older control plane answers neither (its cap is the shared
// "unavailable"), so its refusals keep their untyped message.
func qualificationRefusalReason(status int, body []byte) string {
	if status != 409 {
		return ""
	}
	var answer struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &answer) != nil {
		return ""
	}
	switch answer.Error {
	case cpQualificationHistoryFull:
		return refusalQualificationHistoryFull
	case cpQualificationRateLimited:
		return refusalQualificationRateLimited
	}
	return ""
}

// QualificationRefusalReason returns the node's constant text for a typed
// control-plane refusal of qualification (the history backstop or the
// challenge rate), or "" for any other error.
func QualificationRefusalReason(err error) string {
	var r *qualificationRefused
	if errors.As(err, &r) {
		return r.reason
	}
	return ""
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
	reason := ""
	if r.Reason == refusalQualificationHistoryFull || r.Reason == refusalQualificationRateLimited {
		reason = r.Reason
	}
	return &qualificationRefused{stage: stage, status: r.Status, reason: reason}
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
//
// Unverified cleanup is reported before a generation mismatch: it is the
// condition that needs host inspection. A clean receipt that differs only in
// its host generation is otherGenerationReceipt, which callers handle first.
func unusableReceipt(p qualificationProgress, r hostruntime.Receipt) *qualificationUnusableReceipt {
	switch {
	case r.OperationID != p.Challenge.ID:
		return &qualificationUnusableReceipt{challenge: p.Challenge.ID, reason: unusableMismatch}
	case !r.Evidence.CleanupVerified:
		return &qualificationUnusableReceipt{challenge: p.Challenge.ID, reason: unusableCleanupUnverified}
	case r.GenerationSHA256 != p.Generation:
		return &qualificationUnusableReceipt{challenge: p.Challenge.ID, reason: unusableMismatch}
	}
	return nil
}

// otherGenerationReceipt reports a clean receipt (cleanup verified) for the
// attempt's own operation that names another host generation than the
// attempt: the host generation changed between the node's probe and the
// helper's start of the smoke, so the helper ran and journaled the operation
// under the new generation. Such a receipt can never qualify the attempt, and
// persisted progress cannot hold it, but it proves that the helper finished
// the operation and cleaned it up.
func otherGenerationReceipt(p qualificationProgress, r hostruntime.Receipt) bool {
	return p.Challenge != nil && r.OperationID == p.Challenge.ID && r.Evidence.CleanupVerified && r.GenerationSHA256 != p.Generation && qualificationHex64.MatchString(r.GenerationSHA256)
}

// qualificationAbandoned is the typed end of an attempt whose smoke ran on
// another host generation: otherGenerationReceipt, from the smoke reply or,
// after a restart or a lost reply, from the helper's read-only history once
// the node reports the new generation. Like any attempt superseded by a
// generation change, the attempt is archived as generation_changed (with that
// receipt, in other_generation_receipt) and its progress is cleared, so the
// next heartbeat qualifies afresh with a new key on the current generation.
// Nothing is submitted, retired or run for the abandoned challenge; the
// control plane's challenge names the old generation and simply expires.
// The same applies when that history holds the attempt's own clean receipt
// for its own generation (a lost smoke reply followed by a generation change):
// the receipt is retained first, exactly as the smoke reply would have been,
// and archived with the attempt. Before, the other-generation receipt was
// refused as unusable, the started attempt then waited as
// errQualificationPreviousUnsolved on every later heartbeat, and explicit
// recovery refused the same receipt, so the node stayed Validating for good.
type qualificationAbandoned struct{ challenge string }

func (e *qualificationAbandoned) Error() string {
	return "qualification attempt " + e.challenge + " abandoned after a host generation change; archived as generation_changed, the next heartbeat qualifies afresh"
}

// QualificationAbandoned reports whether err is (or wraps) the end of an
// attempt abandoned after a host generation change.
func QualificationAbandoned(err error) bool {
	var a *qualificationAbandoned
	return errors.As(err, &a)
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
	return acceptanceDefectDigest(a, q, generation, receiptDigest(r))
}

// acceptanceDefectDigest is acceptanceDefect for the receipt with digest
// receipt.
func acceptanceDefectDigest(a qualificationAccepted, q qualificationChallenge, generation, receipt string) string {
	switch {
	case a.ChallengeID != q.ID:
		return malformedAcceptanceChallenge
	case a.Epoch != q.Epoch:
		return malformedAcceptanceEpoch
	case a.GenerationSHA256 != generation:
		return malformedGeneration
	case a.ReceiptSHA256 != receipt || !qualificationHex64.MatchString(receipt):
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
	if Retryable(err) || QualificationRecoveryRequired(err) || QualificationRefused(err) || QualificationHistoryFull(err) || QualificationReceiptUnusable(err) || QualificationChallengeMalformed(err) || QualificationAcceptanceMalformed(err) || QualificationAbandoned(err) {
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

// QualificationAllowRetry reports a receipt whose smoke retried one allow
// probe (docs/renewal-smoke-probe-retry.md): Result is "accepted" when the
// control plane accepted it, "failed" when the retained receipt is a clean
// failure. The fields come from the receipt's own record.
type QualificationAllowRetry struct {
	Stage         string
	Result        string
	FirstExitCode int
	FirstTimedOut bool
}

// QualificationAllowRetryObserver receives each retried receipt once: when
// it is retained as failed, or when its acceptance is committed. It is
// called without locks held and must not block.
type QualificationAllowRetryObserver func(QualificationAllowRetry)

func (c *Client) SetQualificationAllowRetryObserver(o QualificationAllowRetryObserver) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.qualificationAllowRetry = o
}

func (c *Client) observeAllowRetry(r *hostruntime.Receipt, result string) {
	if r == nil || r.Evidence.Network == nil || r.Evidence.Network.AllowRetry == nil {
		return
	}
	c.mu.Lock()
	o := c.qualificationAllowRetry
	c.mu.Unlock()
	if o == nil {
		return
	}
	record := r.Evidence.Network.AllowRetry
	event := QualificationAllowRetry{Stage: record.Stage, Result: result}
	if len(record.Attempts) > 0 {
		event.FirstExitCode, event.FirstTimedOut = record.Attempts[0].ExitCode, record.Attempts[0].TimedOut
	}
	o(event)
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

// All commits after unlocked work must refuse an uncertain identity
// before modifying progress or archiving a recovery record.
func (c *Client) checkQualificationViewLocked(p *qualificationProgress, v *qualificationView) error {
	if c.unconfirmed != nil {
		return errIdentityUnconfirmed
	}
	if c.state.Qualification != p || c.qualificationEpoch != v.epoch || c.state.NodeID != v.node {
		return errStateChanged
	}
	return nil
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
	if err := c.checkQualificationViewLocked(p, v); err != nil {
		return err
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
	if p != nil {
		v = c.qualificationViewLocked(p)
	}
	c.mu.Unlock()
	if err == errQualificationPreviousUnsolved && p != nil {
		return c.resolvePreviousGeneration(ctx, p, &v)
	}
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
		if otherGenerationReceipt(v.progress, r) {
			return c.abandonQualification(p, &v, &r)
		}
		if u := unusableReceipt(v.progress, r); u != nil {
			c.qualificationUnusable = u
			return u
		}
		// A clean failed receipt is retained and is never replaced by another attempt.
		if e := c.commitQualification(p, &v, func() { p.Receipt = &r }); e != nil {
			return e
		}
		if !r.ValidQualificationEvidence() {
			c.observeAllowRetry(&r, "failed")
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
	c.observeAllowRetry(v.progress.Receipt, "accepted")
	return c.bindQualificationProvenance(ctx, p)
}

// qualificationRenewalLead schedules another attempt from validated progress. Use the longer
// of the receipt and control-plane intervals, never subtract across hosts.
// Cap before adding so even widely separated wall times cannot overflow.
// This only schedules the request. The control plane still owns validity.
func qualificationRenewalLead(p *qualificationProgress) time.Duration {
	const margin = 45 * time.Second
	elapsed := max(p.Receipt.CompletedAt.Sub(p.Receipt.StartedAt), p.Accepted.AcceptedAt.Sub(p.Challenge.IssuedAt))
	return max(time.Minute, min(elapsed, 3*time.Minute-margin)+margin)
}

// prepareQualificationLocked performs the local-only part of qualify under mu:
// validation, archiving superseded progress and creating new progress. It
// returns the progress to advance, and bindOnly when current accepted progress
// needs only its provenance binding.
func (c *Client) prepareQualificationLocked(generation string, current bool) (*qualificationProgress, bool, error) {
	if c.unconfirmed != nil {
		return nil, false, errIdentityUnconfirmed
	}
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
				// qualify asks the helper's history before it reports this.
				return p, false, errQualificationPreviousUnsolved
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
			if current && time.Now().Add(qualificationRenewalLead(p)).Before(p.Accepted.ValidUntil) {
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

// resolvePreviousGeneration handles a started attempt without a receipt on a
// previous host generation. Only a clean receipt for the attempt's operation,
// read from the helper's history (read-only; no launch, fence or journal
// change), ends it: the attempt is archived as generation_changed and the
// next heartbeat qualifies afresh. Without such a receipt (no lookup hook, a
// helper error, no record, unverified cleanup, another operation) the attempt
// is ambiguous and still waits as errQualificationPreviousUnsolved for
// explicit recovery, which fences a missing operation. The lookup is repeated
// at each heartbeat, so a transient helper error does not leave it stuck.
func (c *Client) resolvePreviousGeneration(ctx context.Context, p *qualificationProgress, v *qualificationView) error {
	if v.lookup == nil || v.progress.Challenge == nil {
		return errQualificationPreviousUnsolved
	}
	r, found, e := v.lookup(ctx, v.socket, v.progress.Challenge.ID)
	if e != nil || !found {
		return errQualificationPreviousUnsolved
	}
	if otherGenerationReceipt(v.progress, r) {
		return c.abandonQualification(p, v, &r)
	}
	if unusableReceipt(v.progress, r) != nil {
		return errQualificationPreviousUnsolved
	}
	// The attempt's own clean receipt, whose reply was lost: retain it as
	// the smoke reply would have been, then archive it with the attempt.
	if e := c.commitQualification(p, v, func() { p.Receipt = &r }); e != nil {
		return e
	}
	return c.abandonQualification(p, v, nil)
}

// abandonQualification archives the installed attempt p as
// generation_changed, with otherGeneration when set, and clears progress,
// under mu and only if p is still the installed progress at v's epoch.
func (c *Client) abandonQualification(p *qualificationProgress, v *qualificationView, otherGeneration *hostruntime.Receipt) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.checkQualificationViewLocked(p, v); err != nil {
		return err
	}
	if e := c.archiveQualificationWith(p, "generation_changed", otherGeneration); e != nil {
		return e
	}
	c.state.Qualification = nil
	c.qualificationEpoch++
	if e := c.save(); e != nil {
		c.state.Qualification = p
		return e
	}
	return &qualificationAbandoned{challenge: p.Challenge.ID}
}
