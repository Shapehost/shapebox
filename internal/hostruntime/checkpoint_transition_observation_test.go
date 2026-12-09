package hostruntime

import (
	"github.com/shapehost/shapebox/internal/executiongrant"
	"strings"
	"testing"
	"time"
)

func transitionObservationFixture(t *testing.T) (TransitionOwnershipObservationRequest, TransitionOwnershipObservationResult, string) {
	t.Helper()
	collect, _ := transitionCollectFixture(t)
	q := TransitionOwnershipObservationRequest{Version: 1, ChallengeID: strings.Repeat("ab", 16), Resume: collect.Resume, IssuedAt: collect.IssuedAt, ExpiresAt: collect.IssuedAt.Add(30 * time.Second)}
	key, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := executiongrant.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	c := q.Resume.Command
	at := c.IssuedAt
	grant, err := signer.SignCheckpoint(executiongrant.CheckpointTransitionResumeScope, q.Resume.ExecutionSHA256, c.Evidence.NodeID, c.Identity.NodeGenerationSHA256, c.Identity.OperationID, at, at.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	r := TransitionOwnershipObservationResult{Version: 1, Request: q, Ownership: collect.ExpectedOwnership, ExecutionGrant: grant, PreparedSHA256: strings.Repeat("a", 64), LaunchedSHA256: strings.Repeat("b", 64), ExitProofSHA256: snapshotHash(*collect.ExpectedOwnership.ResumeExit), ObservedAt: q.IssuedAt.Add(time.Second)}
	if !r.ValidForIssuer(q, signer.PublicKey()) {
		t.Fatal("invalid signed observation fixture")
	}
	return q, r, signer.PublicKey()
}
func TestTransitionOwnershipObservationExactContract(t *testing.T) {
	q, r, public := transitionObservationFixture(t)
	before := r.SHA256()
	if before == "" || !q.ValidAt(q.IssuedAt) || q.ValidAt(q.ExpiresAt) {
		t.Fatal("invalid observation interval")
	}
	for _, kind := range []string{"challenge", "resume-execution", "phase", "missing-running-runtime", "exit-before-start", "exit-runtime", "exit-hash", "prepared-hash", "observed-expired", "grant-command", "grant-signature", "wrong-issuer"} {
		t.Run(kind, func(t *testing.T) {
			copy := r
			issuer := public
			switch kind {
			case "challenge":
				copy.Request.ChallengeID = strings.Repeat("f", 32)
			case "resume-execution":
				copy.Request.Resume.ExecutionSHA256 = strings.Repeat("f", 64)
			case "phase":
				copy.Ownership.Phase = "transition_running"
			case "missing-running-runtime":
				copy.Ownership.Runtime = nil
			case "exit-before-start":
				exit := *copy.Ownership.ResumeExit
				exit.ExitedAt = q.Resume.Status.StartedAt.Add(-time.Nanosecond)
				copy.Ownership.ResumeExit = &exit
				copy.ExitProofSHA256 = snapshotHash(exit)
			case "exit-runtime":
				exit := *copy.Ownership.ResumeExit
				exit.Runtime.PID++
				copy.Ownership.ResumeExit = &exit
				copy.ExitProofSHA256 = snapshotHash(exit)
			case "exit-hash":
				copy.ExitProofSHA256 = strings.Repeat("f", 64)
			case "prepared-hash":
				copy.PreparedSHA256 = ""
			case "observed-expired":
				copy.ObservedAt = q.ExpiresAt
			case "grant-command":
				copy.ExecutionGrant.Payload.CommandSHA256 = strings.Repeat("f", 64)
			case "grant-signature":
				copy.ExecutionGrant.Signature = "invalid"
			case "wrong-issuer":
				key, _ := executiongrant.GenerateKey()
				s, _ := executiongrant.NewSigner(key)
				issuer = s.PublicKey()
			}
			if copy.ValidForIssuer(q, issuer) {
				t.Fatal("substituted observation accepted")
			}
		})
	}
	if r.SHA256() != before {
		t.Fatal("validation mutated source")
	}
	long := q
	long.ExpiresAt = long.IssuedAt.Add(31 * time.Second)
	if long.Valid() {
		t.Fatal("unbounded observation accepted")
	}
}
