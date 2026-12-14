//go:build integration

package machines

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestTransitionOwnershipObservationRetainsAllocations(t *testing.T) {
	transitionOwnershipObservationThenCleanup(t, nil)
}

// transitionOwnershipObservationThenCleanup launches a transition, observes
// its ownership and completes its transition cleanup. beforeCleanup, when
// set, runs right before the cleanup admission.
func transitionOwnershipObservationThenCleanup(t *testing.T, beforeCleanup func(*Store, *sql.DB, context.Context, TransitionOperation)) {
	t.Helper()
	s, db, ctx, cert, r := terminalTransitionFixture(t)
	c := r.Command
	q, _, err := s.prepareTransitionResume(ctx, cert, r.CheckpointID, c.SHA256())
	if err != nil {
		t.Fatal("launch prepare", err)
	}
	ev := c.CheckpointTransition.Evidence
	p := hostruntime.TransitionResumePreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("2", 32), SourceProvenanceSHA256: ev.Source.ProvenanceSHA256, TargetProvenanceSHA256: ev.Target.ProvenanceSHA256, CurrentRootSHA256: transitionTestHash(ev.Target.Root), CurrentLaneSHA256: c.NodeGeneration, PayloadInventorySHA256: strings.Repeat("3", 64), PreparedAt: q.IssuedAt, ExpiresAt: q.ExpiresAt}
	e := hostruntime.TransitionResumeExecution{Version: 1, Request: q, Preparation: p}
	g, err := s.authorizeTransitionResume(ctx, cert, e)
	if err != nil {
		t.Fatal(err)
	}
	status := runtimeReport(c, "running", true).Status
	status.StartedAt = g.Payload.IssuedAt
	status.ProfileSHA256 = c.CheckpointTransition.ProfileSHA256
	shape := c.Template.EffectiveRuntimeProfile()
	status.RuntimeProfile = &shape
	status.RuntimeProfileSHA256 = shape.SHA256()
	status.GuestBootID = c.CheckpointTransition.Manifest.Source.GuestBootID
	status.Evidence.GuestBootID = status.GuestBootID
	launched := hostruntime.TransitionResumeResult{Version: 1, ExecutionSHA256: e.SHA256(), Command: *c.CheckpointTransition, Status: status, Runtime: checkpoint.RuntimeIdentity{OperationID: c.OperationID, CommandSHA256: c.SHA256(), HostBootID: ev.Target.Compatibility.HostBootID, PID: 100, StartTicks: 1, CgroupDevice: 1, CgroupInode: 2}, CompletedAt: time.Now().UTC()}
	if _, _, err = s.completeTransitionResume(ctx, cert, launched); err != nil {
		t.Fatal("launch completion", err)
	}

	observedRequest, originalObservationGrant, err := s.requestTransitionOwnershipObservation(ctx, "admin", execProject, r.CheckpointID)
	if err != nil {
		t.Fatal(err)
	}

	for _, commit := range []bool{false, true} {
		fault := unconfirmedRelease(t, ctx, s, commit)
		request, grant, err := fault.AuthorizeCheckpointTransitionOwnershipObservation(ctx, cert, observedRequest.ChallengeID, observedRequest.SHA256())
		if !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(request).IsZero() || !reflect.ValueOf(grant).IsZero() {
			t.Errorf("commit=%v unconfirmed observation: %v", commit, err)
		}
	}
	delivered, deliveryGrant, deliveryErr := s.AuthorizeCheckpointTransitionOwnershipObservation(ctx, cert, observedRequest.ChallengeID, observedRequest.SHA256())
	if deliveryErr != nil || !sameCheckpointJSON(delivered, observedRequest) || deliveryGrant.Signature != originalObservationGrant.Signature {
		t.Fatal("exact observation delivery changed challenge or lifetime", deliveryErr)
	}
	if _, _, deliveryErr = s.AuthorizeCheckpointTransitionOwnershipObservation(ctx, cert, observedRequest.ChallengeID, strings.Repeat("f", 64)); deliveryErr == nil {
		t.Fatal("substituted observation selection accepted")
	}

	alternate, _, alternateErr := s.requestTransitionOwnershipObservation(ctx, "admin", execProject, r.CheckpointID)
	if alternateErr != nil {
		t.Fatal(alternateErr)
	}
	r.Result = &launched
	owner := transitionExpectedOwner(r)
	exit := checkpoint.ExitProof{Runtime: launched.Runtime, ReceiptSHA256: strings.Repeat("f", 64), ExitedAt: time.Now().UTC()}
	owner.ResumeExit = &exit
	owner.Revision++
	owner.Phase = "transition_exited"
	result := hostruntime.TransitionOwnershipObservationResult{Version: 1, Request: observedRequest, Ownership: owner, ExecutionGrant: g, PreparedSHA256: strings.Repeat("a", 64), LaunchedSHA256: strings.Repeat("b", 64), ExitProofSHA256: transitionTestHash(exit), ObservedAt: time.Now().UTC()}
	if !result.ValidForIssuer(observedRequest, s.signer.PublicKey()) {
		t.Fatal("observation fixture invalid")
	}
	// A genuine signature that was never issued into the launch ledger is not
	// historical authority for this accepted runtime.
	unrecorded := result
	unrecorded.ExecutionGrant, err = s.signer.SignCheckpoint(g.Payload.Scope, observedRequest.Resume.ExecutionSHA256, c.NodeID, c.NodeGeneration, c.OperationID, g.Payload.IssuedAt.Add(-time.Second), g.Payload.ExpiresAt.Add(-time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.completeTransitionOwnershipObservation(ctx, cert, unrecorded); err == nil {
		t.Fatal("unrecorded launch interval accepted")
	}
	foreign := result
	foreign.Ownership.PriorOwnership.Revision++
	if _, err = s.completeTransitionOwnershipObservation(ctx, cert, foreign); err == nil {
		t.Fatal("historical owner substitution accepted")
	}
	for _, mutation := range []string{
		`UPDATE nodes SET reported_generation=repeat('e',64) WHERE id='` + c.NodeID + `'`,
		`UPDATE auth_users SET platform_admin=false WHERE id='admin'`,
	} {
		// Restore exact authorized fixture after each refused observation.
		if _, err = db.ExecContext(ctx, mutation); err != nil {
			t.Fatal(err)
		}
		if _, _, deliveryErr = s.AuthorizeCheckpointTransitionOwnershipObservation(ctx, cert, observedRequest.ChallengeID, observedRequest.SHA256()); deliveryErr == nil {
			t.Fatal("revoked observation redelivered")
		}
		if _, err = s.completeTransitionOwnershipObservation(ctx, cert, result); err == nil {
			t.Fatal("revoked observation accepted")
		}
		if _, err = db.ExecContext(ctx, `UPDATE nodes SET reported_generation=$2 WHERE id=$1`, c.NodeID, c.NodeGeneration); err != nil {
			t.Fatal(err)
		}
		if _, err = db.ExecContext(ctx, `UPDATE auth_users SET platform_admin=true WHERE id='admin'`); err != nil {
			t.Fatal(err)
		}
	}
	if replay, err := s.completeTransitionOwnershipObservation(ctx, cert, result); err != nil || replay {
		t.Fatal("complete", err)
	}
	for _, commit := range []bool{false, true} {
		fault := unconfirmedRelease(t, ctx, s, commit)
		if replay, err := fault.completeTransitionOwnershipObservation(ctx, cert, result); !errors.Is(err, errReleaseCommit) || replay {
			t.Errorf("commit=%v unconfirmed observation replay: %v", commit, err)
		}
	}
	if replay, err := s.completeTransitionOwnershipObservation(ctx, cert, result); err != nil || !replay {
		t.Fatal("replay", err)
	}
	if _, _, deliveryErr = s.AuthorizeCheckpointTransitionOwnershipObservation(ctx, cert, observedRequest.ChallengeID, observedRequest.SHA256()); deliveryErr == nil {
		t.Fatal("completed observation reauthorized")
	}

	if _, _, deliveryErr = s.AuthorizeCheckpointTransitionOwnershipObservation(ctx, cert, alternate.ChallengeID, alternate.SHA256()); deliveryErr == nil {
		t.Fatal("superseded observation challenge redelivered")
	}
	changed := result
	changed.PreparedSHA256 = strings.Repeat("c", 64)
	if _, err = s.completeTransitionOwnershipObservation(ctx, cert, changed); err == nil {
		t.Fatal("conflicting observation accepted")
	}
	var held bool
	if err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id=$1 AND compute_released_at IS NULL AND disk_released_at IS NULL AND released_at IS NULL) AND NOT EXISTS(SELECT 1 FROM checkpoint_resume_copy_releases WHERE resume_operation_id=$2)`, c.MachineID, c.OperationID).Scan(&held); err != nil || !held {
		t.Fatal("observation released allocations", err)
	}
	raw, _ := json.Marshal(result)
	if _, err = db.ExecContext(ctx, `UPDATE checkpoint_transition_owner_observations SET preparation_request=$2 WHERE challenge_id=$1`, observedRequest.ChallengeID, string(raw)); err == nil {
		t.Fatal("challenge history mutable")
	}
	if beforeCleanup != nil {
		beforeCleanup(s, db, ctx, r)
	}
	completeTransitionCleanupTest(t, s, db, ctx, cert, r)
}
