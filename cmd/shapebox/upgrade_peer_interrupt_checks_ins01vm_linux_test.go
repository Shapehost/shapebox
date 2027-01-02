//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && !ins01rollback && !ins01fleet

package main

import (
	"context"
	"testing"

	"github.com/shapehost/shapebox/internal/serviceinstall"
)

func TestINS01PeerInterruptRequest(t *testing.T) {
	p := ins01ParentApproval{Pair: ins01EligibleReview, Completion: ins01Digest([]byte("installation")), Node: "1234567890abcdef1234567890abcdef", Generation: ins01Digest([]byte("generation")), Review: ins01Digest([]byte("approval")), Permit: ins01Digest([]byte("permit"))}
	in := serviceinstall.INS01LaunchInput{Pair: p.Pair, Completion: p.Completion, Review: p.Review, Permit: p.Permit,
		Enrolled: serviceinstall.INS01VMEnrollment{Node: p.Node, Generation: p.Generation}}
	if !ins01InterruptRequest(in, p) {
		t.Fatal("the installed receipt is required")
	}
	for _, field := range []string{"pair", "missing", "changed", "node", "generation", "review", "permit"} {
		changed, q := in, p
		switch field {
		case "pair":
			changed.Pair = ins01Digest(nil)
			q.Pair = changed.Pair
		case "missing":
			changed.Completion = ""
			q.Completion = ""
		case "changed":
			changed.Completion = ins01Digest(nil)
		case "node":
			changed.Enrolled.Node = ""
		case "generation":
			changed.Enrolled.Generation = ins01Digest(nil)
		case "review":
			changed.Review = ins01Digest(nil)
		case "permit":
			changed.Permit = ins01Digest(nil)
		}
		if ins01InterruptRequest(changed, q) {
			t.Fatal("unexpected launch input", field)
		}
	}
}

func TestINS01PeerInterruptReview(t *testing.T) {
	ctx, owner, op := ins01ConnectedPair(t)
	var keys ins01PrivateRoles
	pubs, err := keys.create()
	if err != nil {
		t.Fatal("child creation")
	}
	defer keys.close()
	bundle, err := owner.issueChild(ctx, pubs)
	if err != nil || op.childOffer(ctx, bundle) != nil {
		t.Fatal("authenticated channels")
	}
	s := ins01PeerScope{Node: "1234567890abcdef1234567890abcdef", Plan: ins01Digest([]byte("plan")), SourceGeneration: ins01Digest([]byte("generation")), Certificate: [32]byte{1}}
	digest := s.interruptDigest(bundle)
	if !ins01ExpectedPin(digest) || digest == s.Plan || digest == ins01RoleDigest(bundle) || digest == ins01EligibleReview || digest != s.interruptDigest(bundle) {
		t.Fatal("unbound review")
	}
	for _, field := range []string{"node", "plan", "generation", "certificate", "completion", "missing", "pair", "role"} {
		changed, other := s, bundle
		valid := false
		switch field {
		case "node":
			changed.Node = "1234567890abcdef1234567890abcdee"
			valid = true
		case "plan":
			changed.Plan = ins01Digest(nil)
			valid = true
		case "generation":
			changed.SourceGeneration = ins01Digest(nil)
			valid = true
		case "certificate":
			changed.Certificate[0] = 10
			valid = true
		case "completion":
			changed.Completion = s.Plan
		case "missing":
			changed.Plan = ""
		case "pair":
			other.Installed.Pair = ins01Digest(nil)
		case "role":
			other.Installed.Leaves[ins01Installer] = bundle.Installed.Leaves[ins01Observer]
		}
		got := changed.interruptDigest(other)
		if got == digest || ins01ExpectedPin(got) != valid {
			t.Fatal("unexpected decision", field)
		}
	}
	// No approval devices are opened. Even authenticated peers need the
	// interrupt-only action and a live, independent review.
	t.Setenv("SB_INS01_ACTION", "peer-coordinate-v1")
	if op.reviewLaunch(ctx, s, bundle) == nil || owner.interruptApproval(ctx, s, bundle) != "" {
		t.Fatal("ordinary approval accepted")
	}
	expired, cancel := context.WithCancel(ctx)
	cancel()
	if op.reviewLaunch(expired, s, bundle) == nil || owner.interruptApproval(expired, s, bundle) != "" {
		t.Fatal("expired approval accepted")
	}
}

func TestINS01PeerInterruptVerdict(t *testing.T) {
	if !ins01InterruptMode || ins01IntentRequests != 9+ins01RecoveryChallenges || (ins01Signal == 0 && ins01LaunchAction != "peer-interrupt-v1") || (ins01Signal == 9 && ins01LaunchAction != "peer-crash-v1" && ins01LaunchAction != "peer-reboot-v1") {
		t.Fatal("not interruption-only")
	}
	v := serviceinstall.INS01Interrupted{Plan: ins01Digest([]byte("plan")), Authorization: ins01Digest([]byte("grant")), Generation: ins01Digest([]byte("generation")), LastStage: ins01Digest([]byte("swapped")), Count: 7, Stage: "swapped", Signal: ins01Signal}
	r := ins01ParentResult{Interrupted: v, Review: ins01Digest([]byte("review"))}
	r.Recovery = ins01TestRecovery(v)
	if !r.valid() {
		t.Fatal("valid stopped diagnosis refused")
	}
	for _, field := range []string{"signal", "stage", "count", "plan", "grant", "generation", "digest", "review", "pair", "repeat"} {
		changed := r
		switch field {
		case "signal":
			changed.Interrupted.Signal = 9 - ins01Signal
		case "stage":
			changed.Interrupted.Stage = "completed"
		case "count":
			changed.Interrupted.Count++
		case "plan":
			changed.Interrupted.Plan = ""
		case "grant":
			changed.Interrupted.Authorization = ""
		case "generation":
			changed.Interrupted.Generation = ""
		case "digest":
			changed.Interrupted.LastStage = ""
		case "review":
			changed.Review = ""
		case "pair":
			changed.Review = ins01EligibleReview
		case "repeat":
			changed.Review = v.Plan
		}
		if changed.valid() {
			t.Fatal("missing or substituted pin", field)
		}
	}
}
