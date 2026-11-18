package executiongrant

import (
	"crypto/ed25519"
	"encoding/base64"
	"time"
)

// Long-running guest exec job scopes. Each authorizes one bounded helper call
// for one job (ExecOperationID) bound to the job command hash. Start is
// one-shot at the helper journal; observe and cancel are repeatable while the
// grant is fresh. The scopes are distinct, so an observe grant can never start
// or cancel a job, and none of them is accepted by the 30-second exec path.
const ExecJobStartScope = "linux_guest_exec_job_start"
const ExecJobObserveScope = "linux_guest_exec_job_observe"
const ExecJobCancelScope = "linux_guest_exec_job_cancel"

// ExecJobScope maps a node control action to its grant scope.
func ExecJobScope(action string) string {
	switch action {
	case "start":
		return ExecJobStartScope
	case "observe":
		return ExecJobObserveScope
	case "cancel":
		return ExecJobCancelScope
	}
	return ""
}

func (s *Signer) SignExecJob(scope, hash, node, generation, operation, jobID string, now time.Time) (Grant, error) {
	if scope != ExecJobStartScope && scope != ExecJobObserveScope && scope != ExecJobCancelScope {
		return Grant{}, ErrInvalid
	}
	g, e := s.Sign(hash, node, generation, operation, now)
	if e != nil {
		return g, e
	}
	g.Payload.Scope = scope
	g.Payload.ExecOperationID = jobID
	if !validPayload(g.Payload) {
		return Grant{}, ErrInvalid
	}
	g.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, signingBytes(g.Payload)))
	return g, nil
}

func VerifyExecJobFor(public string, g Grant, scope, hash, node, generation, operation, jobID string, now time.Time) error {
	if scope != ExecJobStartScope && scope != ExecJobObserveScope && scope != ExecJobCancelScope {
		return ErrInvalid
	}
	if e := Verify(public, g, now); e != nil {
		return e
	}
	p := g.Payload
	if p.Scope != scope || p.ExecOperationID != jobID || p.CommandSHA256 != hash || p.NodeID != node || p.NodeGenerationSHA256 != generation || p.OperationID != operation {
		return ErrInvalid
	}
	return nil
}
