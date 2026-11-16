package nodeclient

import (
	"context"
	"errors"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/machines"
)

type QualificationProvenanceLookup func(context.Context, string, string) (*hostruntime.QualificationProvenance, error)
type QualificationProvenanceBind func(context.Context, string, hostruntime.QualificationProvenanceAcceptance, executiongrant.Grant) error

func (c *Client) SetQualificationProvenanceHelpers(lookup QualificationProvenanceLookup, bind QualificationProvenanceBind) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.qualificationProvenanceLookup = lookup
	c.qualificationProvenanceBind = bind
}
func (c *Client) bindQualificationProvenanceLocked(ctx context.Context, p *qualificationProgress) error {
	if c.qualificationProvenanceLookup == nil || c.qualificationProvenanceBind == nil {
		return nil
	}
	if p == nil || p.Accepted == nil || p.Receipt == nil {
		return errors.New("qualification provenance lacks acceptance")
	}
	if p.ProvenanceSHA256 != "" || p.ProvenanceUnavailable {
		return nil
	}
	capture, e := c.qualificationProvenanceLookup(ctx, c.cfg.HelperSocket, p.Challenge.ID)
	if e != nil {
		return &RequestError{Retryable: true}
	}
	if capture == nil {
		p.ProvenanceUnavailable = true
		return c.save()
	}
	if !capture.Valid() || capture.ReceiptSHA256 != p.Accepted.ReceiptSHA256 || capture.Receipt.OperationID != p.Challenge.ID || capture.Receipt.GenerationSHA256 != p.Generation {
		return errors.New("qualification provenance receipt changed")
	}
	var authorization machines.QualificationProvenanceAuthorization
	if e = c.post(ctx, "/v1/nodes/qualification/provenance-authorize", capture, &authorization, true); e != nil {
		return e
	}
	a, g := authorization.Acceptance, authorization.Grant
	if !a.ValidFor(*capture) || a.NodeID != c.state.NodeID || a.Epoch != p.Accepted.Epoch || !a.AcceptedAt.Equal(p.Accepted.AcceptedAt) || !a.ValidUntil.Equal(p.Accepted.ValidUntil) || g.Payload.Scope != executiongrant.QualificationProvenanceAcceptScope || g.Payload.CommandSHA256 != a.SHA256() || g.Payload.NodeID != a.NodeID || g.Payload.NodeGenerationSHA256 != a.GenerationSHA256 || g.Payload.OperationID != a.ChallengeID {
		return errors.New("qualification provenance authority changed")
	}
	if e = c.qualificationProvenanceBind(ctx, c.cfg.HelperSocket, a, g); e != nil {
		return &RequestError{Retryable: true}
	}
	p.ProvenanceSHA256 = capture.SHA256()
	return c.save()
}
