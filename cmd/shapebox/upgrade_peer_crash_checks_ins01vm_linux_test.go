//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && ins01crash && !ins01rollback && !ins01fleet

package main

import (
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func ins01TestRecovery(v serviceinstall.INS01Interrupted) *ins01CrashResult {
	return &ins01CrashResult{ins01Digest([]byte("decision")), ins01Digest([]byte("heartbeat")), serviceinstall.INS01Recovered{
		Plan: v.Plan, Receipt: ins01Digest([]byte("receipt")), Generation: ins01Digest([]byte("next")), LastStage: ins01Digest([]byte("rollback")), Outcome: "rolled_back", Count: 8}}
}

func TestINS01PeerCrashDecisions(t *testing.T) {
	ctx, owner, op := ins01ConnectedPair(t)
	var k ins01PrivateRoles
	pubs, err := k.create()
	if err != nil {
		t.Fatal(err)
	}
	defer k.close()
	bundle, err := owner.issueChild(ctx, pubs)
	if err != nil || op.childOffer(ctx, bundle) != nil {
		t.Fatal("child")
	}
	scope, _, _ := ins01ForwardFixture(t)
	now := time.Now().UTC()
	v := ins01RecoveryRequest{serviceinstall.INS01Interrupted{Plan: scope.Plan, Generation: scope.SourceGeneration, Authorization: ins01Digest([]byte("authorization")), Count: 7, Stage: "swapped", Signal: 9}, ins01Digest([]byte("completion")), scope.interruptDigest(bundle), now.Add(27 * time.Second)}
	swapped, last := v.links()
	v.Stop.LastStage = swapped
	d := v.digest(scope, bundle, now)
	r := upgradegrant.RollbackHeartbeatRegistration{Node: scope.Node, Certificate: scope.Certificate, Expires: now.Add(time.Hour).Truncate(time.Second), Sequence: 3, Generation: ins01Digest([]byte("fresh")), SourceGeneration: scope.SourceGeneration, Binding: v.binding(), IssuerHeadSHA256: ins01Digest([]byte("head")), RollbackIntentSHA256: last, Intent: now.Add(-time.Minute), RollbackIntent: now}
	o := ins01RecoveryOffer{d, r, now.Add(27 * time.Second), now.Add(100 * time.Second)}
	h := o.digest(v, scope, d, now)
	if !ins01ExpectedPin(d) || !ins01ExpectedPin(h) || h == d || d == v.Interruption || h == v.Interruption {
		t.Fatal("separate decisions")
	}
	for _, key := range []string{"signal", "plan", "grant", "generation", "receipt", "review", "expired", "stage"} {
		p := v
		switch key {
		case "signal":
			p.Stop.Signal = 0
		case "plan":
			p.Stop.Plan = h
		case "grant":
			p.Stop.Authorization = h
		case "generation":
			p.Stop.Generation = h
		case "receipt":
			p.Completion = h
		case "review":
			p.Interruption = h
		case "expired":
			p.Until = now
		case "stage":
			p.Stop.LastStage = h
		}
		if p.digest(scope, bundle, now) != "" {
			t.Fatal(key)
		}
	}
	if o.digest(v, scope, v.Interruption, now) != "" || o.digest(v, scope, d, o.ReviewUntil) != "" {
		t.Fatal("stale registration")
	}
	o.Registration.RollbackIntentSHA256 = swapped
	if o.digest(v, scope, d, now) != "" {
		t.Fatal("wrong predecessor")
	}
}
