package transitiontest

import (
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// PreparationPolicyID is the transition policy of Preparation; distinct from
// the fixture resume's own policy.
var PreparationPolicyID = strings.Repeat("0f", 16)

// Preparation is the fixture transition's helper-pair policy under
// PreparationPolicyID, approvable at now (valid from an hour before now for a
// day), and the fixture resume's evidence bound to that policy. Together they
// pass the structural validation of POST /v1/checkpoint-transition-policies
// and of the checkpoint-transition-prepare route, so the browser
// authorization matrix reaches those routes' authorization decision instead
// of an input refusal (findings register SEC-19). It panics unless the policy
// is valid at now and the evidence is a valid diff of it. Neither value was
// observed on a host.
func Preparation(now time.Time) (hostruntime.CheckpointTransitionPolicy, hostruntime.CheckpointTransitionEvidence) {
	c, _ := Resume()
	p := c.Policy
	p.PolicyID = PreparationPolicyID
	at := now.UTC().Truncate(time.Second)
	p.NotBefore, p.ExpiresAt = at.Add(-time.Hour), at.Add(24*time.Hour)
	e := c.Evidence
	e.PolicySHA256 = p.SHA256()
	if !p.ValidAt(now) || !e.Valid() || hostruntime.ValidateCheckpointTransitionDiff(p, e) != nil {
		panic("invalid transition preparation fixture")
	}
	return p, e
}
