//go:build integration

package machines

import (
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

func TestStopVerificationApproval(t *testing.T) {
	s, db, ctx, cert, c := observationFixture(t)
	auditSigner(t, s)
	running := runtimeReport(c, "running", true)
	if _, _, err := s.ObserveRuntime(ctx, cert, running); err != nil {
		t.Fatal(err)
	}
	request := executiongrant.StopVerificationRequest{
		NodeID: c.NodeID, NodeGenerationSHA256: c.NodeGeneration, OperationID: c.OperationID, CommandSHA256: c.SHA256(),
		StopOperationID: strings.Repeat("c", 32), ShutdownRequestSHA256: strings.Repeat("b", 64), Challenge: strings.Repeat("d", 64),
	}
	reject := func(r executiongrant.StopVerificationRequest) {
		t.Helper()
		if got, err := s.approveStopVerification(ctx, cert, r); err == nil || got != (executiongrant.StopVerificationApproval{}) {
			t.Fatal("unexpected approval", err)
		}
	}
	reject(request)
	stop, _, err := s.Stop(ctx, "operator", "project", c.MachineID, "stop-verification")
	if err != nil {
		t.Fatal(err)
	}
	stopped := shutdownObservation(t, c, running, stop.OperationID)
	request.StopOperationID = stop.OperationID
	request.ShutdownRequestSHA256 = stopped.Status.Shutdown.RequestSHA256
	for _, change := range []func(*executiongrant.StopVerificationRequest){
		func(r *executiongrant.StopVerificationRequest) { r.NodeID = "other" },
		func(r *executiongrant.StopVerificationRequest) { r.StopOperationID = strings.Repeat("a", 32) },
		func(r *executiongrant.StopVerificationRequest) { r.CommandSHA256 = strings.Repeat("c", 64) },
		func(r *executiongrant.StopVerificationRequest) { r.NodeGenerationSHA256 = strings.Repeat("f", 64) },
		func(r *executiongrant.StopVerificationRequest) { r.Challenge = "" },
	} {
		wrong := request
		change(&wrong)
		reject(wrong)
	}
	a, err := s.approveStopVerification(ctx, cert, request)
	if err != nil || executiongrant.VerifyStopVerification(s.signer.PublicKey(), a, request, time.Now()) != nil {
		t.Fatal("pending approval", err)
	}
	if _, _, err = s.ObserveRuntime(ctx, cert, stopped); err != nil {
		t.Fatal(err)
	}
	reject(request)
	input := StopResult{StopOperationID: stop.OperationID, CommandSHA256: c.SHA256(), Status: stopped.Status}
	if _, _, err = s.CompleteStop(ctx, cert, input); err != nil {
		t.Fatal(err)
	}
	reject(request)
	if _, err = s.AuthorizeStop(ctx, cert, c.OperationID, c.SHA256()); err != nil {
		t.Fatal("ordinary replay failed", err)
	}
	if _, err = db.ExecContext(ctx, "UPDATE nodes SET revoked_at=clock_timestamp() WHERE id=$1", c.NodeID); err != nil {
		t.Fatal(err)
	}
	if _, err = s.approveStopVerification(ctx, cert, request); err != ErrUnauthorized {
		t.Fatal("revocation", err)
	}
}
