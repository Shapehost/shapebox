package machines

import (
	"context"
	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/auth"
	"time"
)

// Provision once per administrator. The refusal window spans sessions,
// nodes and request keys. This private adapter is single-writer only.
type sessionUpgradeIssuer struct {
	store    *Store
	actor    string
	maxAge   time.Duration
	refusals *audit.UpgradeRefusals
}

func newSessionUpgradeIssuer(store *Store, actor string, maxAge time.Duration) *sessionUpgradeIssuer {
	return &sessionUpgradeIssuer{store: store, actor: actor, maxAge: maxAge, refusals: audit.NewUpgradeRefusals(actor)}
}

type upgradeSessionAttempt struct {
	principal     auth.Principal
	maxAge        time.Duration
	policyRefused bool
}

func (u *sessionUpgradeIssuer) accepts(ctx context.Context, p auth.Principal) bool {
	request, ok := audit.RequestFrom(ctx)
	return ok && u != nil && u.store != nil && u.store.db != nil && u.refusals != nil && u.maxAge >= 0 &&
		commandID.MatchString(p.SessionID) && commandID.MatchString(u.actor) &&
		u.actor == p.User.ID && request.UserID == u.actor && request.AuthnMethod == audit.AuthnSession && request.AuthSessionID == p.SessionID
}

// Neither the request nor its archive can supply the session or the
// independent evidence. The caller must authenticate them separately.
func (u *sessionUpgradeIssuer) issue(ctx context.Context, p auth.Principal, key string, req upgradeIssueRequest, e upgradeIssueEvidence) ([]byte, error) {
	if !u.accepts(ctx, p) {
		return nil, ErrUnauthorized
	}
	attempt := &upgradeSessionAttempt{principal: p, maxAge: u.maxAge}
	e.session = attempt
	raw, err := u.store.issueUpgrade(ctx, u.actor, key, req, e)
	// All issuer transactions and any installation lease have returned.
	// Only a final locked policy decision can set this flag. In particular
	// a witness or archive error cannot trigger a refusal by error value.
	if attempt.policyRefused && err == ErrConflict && raw == nil {
		u.refusals.Record(ctx, u.store.db, req.NodeID, "conflict")
	}
	return raw, err
}
