package machines

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// The proposal is public. Reuse the exact input whose digest binds retries.
type UpgradeAuthorizationInput = upgradeIssueRequest

type UpgradeAuthorizationRequest struct {
	Key   string `json:"key"`
	Class string `json:"class"`
	UpgradeAuthorizationInput
}

func (r UpgradeAuthorizationRequest) valid() bool {
	_, err := r.digest()
	return err == nil && r.Class == "ii" && text(r.Key, 256)
}

func ParseUpgradeAuthorization(node string, raw []byte) (UpgradeAuthorizationRequest, bool) {
	var zero, r UpgradeAuthorizationRequest
	if len(raw) > 16<<10 || json.Unmarshal(raw, &r) != nil || r.NodeID != node || !r.valid() {
		return zero, false
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(raw, canonical) {
		return zero, false
	}
	return r, true
}

// SignedReply verifies the canonical envelope and every signed request
// field. The grant does not sign the install receipt, actor or request key.
// Only the independently witnessed issuer history can prove that association.
func (r UpgradeAuthorizationRequest) SignedReply(raw []byte, publicKey string, now time.Time) (upgradegrant.Payload, bool) {
	var zero upgradegrant.Payload
	var grant upgradegrant.Envelope
	if !r.valid() || now.IsZero() || len(raw) == 0 || len(raw) > 16<<10 || json.Unmarshal(raw, &grant) != nil {
		return zero, false
	}
	canonical, err := json.Marshal(grant)
	p := grant.Payload
	if err != nil || !bytes.Equal(raw, canonical) || !verifyAppendEnvelope(grant, publicKey) ||
		p.NodeID != r.NodeID || p.GenerationSHA256 != r.GenerationSHA256 || p.ManifestSHA256 != r.ManifestSHA256 ||
		p.PolicyID != r.PolicyID || p.ExpiresAt.Sub(p.IssuedAt) != time.Duration(r.ValiditySeconds)*time.Second ||
		now.Before(p.IssuedAt) || !now.Before(p.ExpiresAt) {
		return zero, false
	}
	return p, true
}

type UpgradeAuthorizationPins = upgradeReleasePins

// Only the independent supervisor supplies these values. It authenticates
// the approved proposal, installation, issuer history and release catalog
// outside the request. Observer must have at most 30 seconds remaining
// and must be canceled on any loss of continuity.
type UpgradeAuthorizationReview struct {
	Actor, KeySHA256             string                                                              `json:"-"`
	Proposal                     UpgradeAuthorizationInput                                           `json:"-"`
	Observer                     context.Context                                                     `json:"-"`
	Head                         UpgradeIssuerHead                                                   `json:"-"`
	VerifyGenesis                func(context.Context) (upgradegrant.GenesisLease, error)            `json:"-"`
	Refresh                      func(context.Context, UpgradeIssuerHead) (UpgradeIssuerHead, error) `json:"-"`
	Source                       hostruntime.HostGeneration                                          `json:"-"`
	Pins                         UpgradeAuthorizationPins                                            `json:"-"`
	Manifest, Signature, Archive string                                                              `json:"-"`
}

// Read a fresh independent review even for a retry. The callback receives
// no proposal, key, credential or request body. It must not issue grants.
type UpgradeAuthorizationSource func(context.Context) (UpgradeAuthorizationReview, error)

// Provision once for the single writer for this administrator. Copies share
// the same refusal recorder across all sessions, nodes and request keys.
type UpgradeAuthorizer struct {
	issuer *sessionUpgradeIssuer
	source UpgradeAuthorizationSource
}

func (s *Store) NewUpgradeAuthorizer(actor string, maxAge time.Duration, source UpgradeAuthorizationSource) (*UpgradeAuthorizer, error) {
	if s == nil || s.db == nil || s.signer.KeyID() == "" || !commandID.MatchString(actor) || maxAge < 0 || source == nil {
		return nil, ErrInvalid
	}
	return &UpgradeAuthorizer{newSessionUpgradeIssuer(s, actor, maxAge), source}, nil
}

// canReviewUpgrade screens the session before opening an independent
// review. The issuer still checks the administrator and session in its
// transaction before appendUpgrade commits the grant and audit event.
func (a *UpgradeAuthorizer) canReviewUpgrade(ctx context.Context, p auth.Principal) bool {
	return a != nil && a.source != nil && ctx != nil && a.issuer.accepts(ctx, p) &&
		p.User.PlatformAdmin && time.Now().Before(p.ExpiresAt)
}

func (a *UpgradeAuthorizer) Authorize(ctx context.Context, p auth.Principal, r UpgradeAuthorizationRequest) ([]byte, error) {
	if !a.canReviewUpgrade(ctx, p) {
		return nil, ErrUnauthorized
	}
	if !r.valid() || ctx.Err() != nil {
		return nil, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	review, err := a.source(ctx)
	if err != nil || review.Actor != a.issuer.actor || review.Proposal != r.UpgradeAuthorizationInput ||
		review.KeySHA256 != upgradeHistoryHash([]byte(r.Key)) || review.Observer == nil || review.Observer.Err() != nil {
		return nil, ErrConflict
	}
	end, ok := review.Observer.Deadline()
	now := time.Now()
	if !ok || !now.Before(end) || end.After(now.Add(30*time.Second)) || ctx.Err() != nil {
		return nil, ErrConflict
	}
	step, stop := context.WithDeadline(ctx, end)
	defer stop()
	unwatch := context.AfterFunc(review.Observer, stop)
	defer unwatch()
	e := review.evidence()
	if review.Observer.Err() != nil || step.Err() != nil {
		return nil, ErrConflict
	}
	raw, err := a.issuer.issue(step, p, r.Key, r.UpgradeAuthorizationInput, e)
	if err != nil {
		return nil, err
	}
	// A lost reply can represent a committed decision. Only the original
	// request key and a fresh independent head can recover its exact bytes.
	if review.Observer.Err() != nil || step.Err() != nil || !time.Now().Before(end) || len(raw) == 0 {
		return nil, ErrConflict
	}
	return raw, nil
}

func cloneUpgradePin[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// Detach all mutable pins before any SQL wait, refresh or genesis callback.
func (r UpgradeAuthorizationReview) evidence() upgradeIssueEvidence {
	g := r.Source
	g.Artifacts, g.RuntimeProfile = cloneUpgradePin(g.Artifacts), cloneUpgradePin(g.RuntimeProfile)
	if env := cloneUpgradePin(g.ResourceEnvelope); env != nil {
		env.QualificationReserve = cloneUpgradePin(env.QualificationReserve)
		env.Cgroups = slices.Clone(env.Cgroups)
		g.ResourceEnvelope = env
	}
	pins := r.Pins
	pins.SecurityFloor = cloneUpgradePin(pins.SecurityFloor)
	pins.Publisher = slices.Clone(pins.Publisher)
	pins.OtherKeys = slices.Clone(pins.OtherKeys)
	for i, k := range pins.OtherKeys {
		pins.OtherKeys[i] = slices.Clone(k)
	}
	return upgradeIssueEvidence{
		Head: r.Head, VerifyGenesis: r.VerifyGenesis, Refresh: r.Refresh, Source: g,
		Pins: pins, Manifest: r.Manifest, Signature: r.Signature, Archive: r.Archive,
	}
}
