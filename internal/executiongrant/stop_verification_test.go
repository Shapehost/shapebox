package executiongrant

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestStopVerificationApprovalBindings(t *testing.T) {
	raw, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewSigner(raw)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	request := StopVerificationRequest{
		NodeID: "node", NodeGenerationSHA256: strings.Repeat("a", 64), OperationID: strings.Repeat("b", 32),
		CommandSHA256: strings.Repeat("c", 64), StopOperationID: strings.Repeat("d", 32),
		ShutdownRequestSHA256: strings.Repeat("e", 64), Challenge: strings.Repeat("f", 64),
	}
	approval, err := signer.SignStopVerification(request, now)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(approval)
	if err != nil {
		t.Fatal(err)
	}
	var decoded StopVerificationApproval
	if err = json.Unmarshal(body, &decoded); err != nil {
		t.Fatal(err)
	}
	verify := func(a StopVerificationApproval, r StopVerificationRequest, at time.Time) bool {
		return VerifyStopVerification(signer.PublicKey(), a, r, at) == nil
	}
	if !verify(decoded, request, now) || !verify(decoded, request, approval.ExpiresAt.Add(-time.Nanosecond)) ||
		verify(decoded, request, approval.ExpiresAt) || verify(decoded, request, now.Add(-time.Nanosecond)) {
		t.Fatal("approval window")
	}
	for _, change := range []func(*StopVerificationRequest){
		func(r *StopVerificationRequest) { r.NodeID = "other" },
		func(r *StopVerificationRequest) { r.NodeGenerationSHA256 = r.CommandSHA256 },
		func(r *StopVerificationRequest) { r.CommandSHA256 = r.Challenge },
		func(r *StopVerificationRequest) { r.OperationID = strings.Repeat("9", 32) },
		func(r *StopVerificationRequest) { r.StopOperationID = strings.Repeat("8", 32) },
		func(r *StopVerificationRequest) { r.ShutdownRequestSHA256 = r.CommandSHA256 },
		func(r *StopVerificationRequest) { r.Challenge = r.ShutdownRequestSHA256 },
	} {
		other := request
		change(&other)
		forged := approval
		forged.Request = other
		if verify(approval, other, now) || verify(forged, other, now) {
			t.Fatal("substituted binding")
		}
	}
	grant, err := signer.SignStop(request.CommandSHA256, request.NodeID, request.NodeGenerationSHA256, request.OperationID, request.StopOperationID, now)
	if err != nil {
		t.Fatal(err)
	}
	grant.Signature, approval.Signature = approval.Signature, grant.Signature
	if verify(approval, request, now) || Verify(signer.PublicKey(), grant, now) == nil {
		t.Fatal("ordinary stop and retry signatures interchangeable")
	}
}
