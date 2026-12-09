package nodeclient

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

type QualificationProvenanceLookup func(context.Context, string, string) (*hostruntime.QualificationProvenance, error)
type QualificationProvenanceBind func(context.Context, string, hostruntime.QualificationProvenanceAcceptance, executiongrant.Grant) error

func (c *Client) SetQualificationProvenanceHelpers(lookup QualificationProvenanceLookup, bind QualificationProvenanceBind) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.qualificationProvenanceLookup = lookup
	c.qualificationProvenanceBind = bind
}

// bindQualificationProvenance binds accepted progress p to its helper
// provenance. The helper lookup, the authorization request and the helper bind
// run without mu; the result commits only if p is unchanged
// (commitQualification). The caller holds qualificationMu.
func (c *Client) bindQualificationProvenance(ctx context.Context, p *qualificationProgress) error {
	c.mu.Lock()
	if c.state.Qualification != p {
		c.mu.Unlock()
		return errStateChanged
	}
	v := c.qualificationViewLocked(p)
	c.mu.Unlock()
	if v.provenanceLookup == nil || v.provenanceBind == nil {
		return nil
	}
	q := v.progress
	if q.Accepted == nil || q.Receipt == nil {
		return errors.New("qualification provenance lacks acceptance")
	}
	if q.ProvenanceSHA256 != "" || q.ProvenanceUnavailable {
		return nil
	}
	capture, e := v.provenanceLookup(ctx, v.socket, q.Challenge.ID)
	if e != nil {
		return &RequestError{Retryable: true}
	}
	if capture == nil {
		return c.commitQualification(p, &v, func() { p.ProvenanceUnavailable = true })
	}
	if !capture.Valid() || capture.ReceiptSHA256 != q.Accepted.ReceiptSHA256 || capture.Receipt.OperationID != q.Challenge.ID || capture.Receipt.GenerationSHA256 != q.Generation {
		return errors.New("qualification provenance receipt changed")
	}
	var authorization machines.QualificationProvenanceAuthorization
	// The authorization is read-only on the control plane (a short-lived
	// signed grant), so an unread reply is repeated at the next heartbeat.
	if e = c.post(ctx, "/v1/nodes/qualification/provenance-authorize", capture, &authorization, true); e != nil {
		return oversizedRetry("qualification provenance authorization", e)
	}
	a, g := authorization.Acceptance, authorization.Grant
	if !a.ValidFor(*capture) || a.NodeID != v.node || a.Epoch != q.Accepted.Epoch || !a.AcceptedAt.Equal(q.Accepted.AcceptedAt) || !a.ValidUntil.Equal(q.Accepted.ValidUntil) || g.Payload.Scope != executiongrant.QualificationProvenanceAcceptScope || g.Payload.CommandSHA256 != a.SHA256() || g.Payload.NodeID != a.NodeID || g.Payload.NodeGenerationSHA256 != a.GenerationSHA256 || g.Payload.OperationID != a.ChallengeID {
		return errors.New("qualification provenance authority changed")
	}
	if e = v.provenanceBind(ctx, v.socket, a, g); e != nil {
		return &RequestError{Retryable: true}
	}
	sum := capture.SHA256()
	return c.commitQualification(p, &v, func() { p.ProvenanceSHA256 = sum })
}
