package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"io"
	"net/http"
	"regexp"
	"time"
)

var qualificationProvenanceID = regexp.MustCompile(`^[0-9a-f]{32}$`)

const qualificationProvenancePath = "/v1/linux-runtime/qualification-provenance"

type QualificationProvenanceRequest struct {
	Operation   string                                         `json:"operation"`
	ChallengeID string                                         `json:"challenge_id,omitempty"`
	Acceptance  *hostruntime.QualificationProvenanceAcceptance `json:"acceptance,omitempty"`
	Grant       *executiongrant.Grant                          `json:"grant,omitempty"`
}
type QualificationProvenanceResponse struct {
	Provenance *hostruntime.QualificationProvenance         `json:"provenance,omitempty"`
	Accepted   *hostruntime.AcceptedQualificationProvenance `json:"accepted,omitempty"`
}
type qualificationProvenanceRuntime interface {
	LookupQualificationProvenance(context.Context, string) (hostruntime.QualificationProvenance, error)
	AcceptQualificationProvenance(context.Context, hostruntime.QualificationProvenanceAcceptance, executiongrant.Grant, string) (hostruntime.AcceptedQualificationProvenance, error)
}

func (h *runtimeHandler) serveQualificationProvenance(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if h.historicalGeneration != "" {
		http.Error(w, "provenance unavailable", 404)
		return
	}
	if r.Method != "POST" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "invalid provenance request", 400)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, hostruntime.CheckpointPrelaunchMaxBytes+8192)
	defer r.Body.Close()
	var in QualificationProvenanceRequest
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(&in) != nil || d.Decode(new(any)) != io.EOF {
		http.Error(w, "invalid provenance request", 400)
		return
	}
	manager, ok := h.manager.(qualificationProvenanceRuntime)
	if !ok {
		if in.Operation == "lookup" && qualificationProvenanceID.MatchString(in.ChallengeID) && in.Acceptance == nil && in.Grant == nil {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(QualificationProvenanceResponse{})
			return
		}
		http.Error(w, "provenance unavailable", 404)
		return
	}
	var result QualificationProvenanceResponse
	switch in.Operation {
	case "lookup":
		if !qualificationProvenanceID.MatchString(in.ChallengeID) || in.Acceptance != nil || in.Grant != nil {
			http.Error(w, "invalid provenance request", 400)
			return
		}
		p, e := manager.LookupQualificationProvenance(r.Context(), in.ChallengeID)
		if e != nil && !errors.Is(e, hostruntime.ErrNotFound) {
			http.Error(w, "provenance lookup failed", 409)
			return
		}
		if e == nil {
			if !p.Valid() || p.Receipt.OperationID != in.ChallengeID {
				http.Error(w, "invalid provenance record", 409)
				return
			}
			result.Provenance = &p
		}
	case "accept":
		if in.ChallengeID != "" || in.Acceptance == nil || in.Grant == nil || in.Acceptance.NodeID != h.trust.NodeID || !in.Acceptance.Valid() {
			http.Error(w, "invalid provenance authority", 403)
			return
		}
		a, g := *in.Acceptance, *in.Grant
		if executiongrant.VerifyCheckpointFor(h.trust.verifierFor(g), g, executiongrant.QualificationProvenanceAcceptScope, a.SHA256(), h.trust.NodeID, a.GenerationSHA256, a.ChallengeID, time.Now().UTC()) != nil {
			http.Error(w, "invalid provenance authority", 403)
			return
		}
		ctx, cancel := context.WithDeadline(r.Context(), g.Payload.ExpiresAt)
		defer cancel()
		accepted, e := manager.AcceptQualificationProvenance(ctx, a, g, h.trust.verifierFor(g))
		if e != nil || accepted.Acceptance.SHA256() != a.SHA256() {
			http.Error(w, "provenance acceptance failed", 409)
			return
		}
		result.Accepted = &accepted
	default:
		http.Error(w, "invalid provenance operation", 400)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}
func LookupQualificationProvenance(ctx context.Context, path, id string) (*hostruntime.QualificationProvenance, error) {
	var result QualificationProvenanceResponse
	if !qualificationProvenanceID.MatchString(id) {
		return nil, hostruntime.ErrInvalid
	}
	raw, _ := json.Marshal(QualificationProvenanceRequest{Operation: "lookup", ChallengeID: id})
	e := helperRequest(ctx, path, 0, clientTimeout, http.MethodPost, qualificationProvenancePath, bytes.NewReader(raw), &result)
	if e != nil {
		return nil, e
	}
	if result.Accepted != nil || (result.Provenance != nil && (!result.Provenance.Valid() || result.Provenance.Receipt.OperationID != id)) {
		return nil, hostruntime.ErrRecoveryRequired
	}
	return result.Provenance, nil
}
func AcceptQualificationProvenance(ctx context.Context, path string, c hostruntime.QualificationProvenanceAcceptance, g executiongrant.Grant) error {
	var result QualificationProvenanceResponse
	if !c.Valid() {
		return hostruntime.ErrInvalid
	}
	raw, _ := json.Marshal(QualificationProvenanceRequest{Operation: "accept", Acceptance: &c, Grant: &g})
	e := helperRequest(ctx, path, 0, clientTimeout, http.MethodPost, qualificationProvenancePath, bytes.NewReader(raw), &result)
	if e != nil {
		return e
	}
	if result.Provenance != nil || result.Accepted == nil || result.Accepted.Acceptance.SHA256() != c.SHA256() {
		return hostruntime.ErrRecoveryRequired
	}
	return nil
}
