//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/machines"
)

func ins01TestLaunchRequest(t *testing.T) ins01LaunchRequest {
	t.Helper()
	r := ins01LaunchRequest{
		pair: ins01LaunchPair, completion: hash([]byte("installation")),
		enrolled: INS01VMEnrollment{Node: strings.Repeat("3", 32), Generation: hash([]byte("running")), Fingerprint: [32]byte{1},
			CycleApproval: "inspect-v1," + ins01CycleSource + "," + ins01CycleAgent},
		read: func(context.Context, string, string, string) ([]string, error) {
			t.Fatal("SQL read during approval")
			return nil, nil
		},
	}
	r.approved = ins01LaunchApproval{Actor: strings.Repeat("4", 32), Class: "ii", KeySHA256: hash([]byte("request")), TargetPolicySHA256: hash([]byte("target")),
		Proposal: machines.UpgradeAuthorizationInput{NodeID: r.enrolled.Node, GenerationSHA256: r.enrolled.Generation, InstallSHA256: r.completion,
			ManifestSHA256: ins01LaunchTarget, PolicyID: strings.Repeat("5", 32), ValiditySeconds: 600}}
	return ins01ApproveForTest(t, r)
}

func ins01ApproveForTest(t *testing.T, r ins01LaunchRequest) ins01LaunchRequest {
	t.Helper()
	b, err := json.Marshal(r.approved)
	if err != nil {
		t.Fatal(err)
	}
	r.review = hash(b)
	r.permit = hash([]byte(ins01LaunchDomain + r.pair + r.completion + r.enrolled.Generation + r.review))
	return r
}

func TestINS01LaunchRequest(t *testing.T) {
	r := ins01TestLaunchRequest(t)
	if !r.authorized() {
		t.Fatal("valid ordinary request refused")
	}
	other := "rollback-launch"
	if INS01RollbackPair {
		other = "ordinary-launch"
	}
	for _, domain := range []string{other, "eligible-proposal", "reserve-intent", "stop-admission", "operator-login", "thawed-snapshot"} {
		t.Run(domain, func(t *testing.T) {
			bad := r
			bad.permit = hash([]byte("shapebox/ins01-" + domain + "-test/v1\x00" + r.pair + r.completion + r.enrolled.Generation + r.review))
			if bad.authorized() {
				t.Fatal("unrelated approval domain accepted")
			}
		})
	}
	for name, change := range map[string]func(*ins01LaunchRequest){
		"pair":         func(x *ins01LaunchRequest) { x.pair = hash([]byte("another publisher")) },
		"manifest":     func(x *ins01LaunchRequest) { x.approved.Proposal.ManifestSHA256 = hash([]byte("another target")) },
		"service":      func(x *ins01LaunchRequest) { x.enrolled.Node = strings.Repeat("f", 32) },
		"cycle":        func(x *ins01LaunchRequest) { x.enrolled.CycleApproval = "inspect-v1" },
		"fingerprint":  func(x *ins01LaunchRequest) { x.enrolled.Fingerprint = [32]byte{} },
		"generation":   func(x *ins01LaunchRequest) { x.enrolled.Generation = hash([]byte("substitution")) },
		"installation": func(x *ins01LaunchRequest) { x.completion = hash([]byte("other install")) },
		"class":        func(x *ins01LaunchRequest) { x.approved.Class = "i" },
		"request":      func(x *ins01LaunchRequest) { x.approved.KeySHA256 = hash(nil) },
		"time":         func(x *ins01LaunchRequest) { x.approved.Proposal.ValiditySeconds++ },
		"SQL":          func(x *ins01LaunchRequest) { x.read = nil },
	} {
		t.Run(name, func(t *testing.T) {
			bad := r
			change(&bad)
			if bad.authorized() || ins01ApproveForTest(t, bad).authorized() {
				t.Fatal("invalid authority accepted")
			}
		})
	}
	for name, change := range map[string]func(*ins01LaunchRequest){
		"actor":          func(x *ins01LaunchRequest) { x.approved.Actor = strings.Repeat("6", 32) },
		"policy":         func(x *ins01LaunchRequest) { x.approved.Proposal.PolicyID = strings.Repeat("a", 32) },
		"target":         func(x *ins01LaunchRequest) { x.approved.TargetPolicySHA256 = hash([]byte("changed policy")) },
		"request-digest": func(x *ins01LaunchRequest) { x.approved.KeySHA256 = hash([]byte("new request")) },
		"review":         func(x *ins01LaunchRequest) { x.review = hash([]byte("another review")) },
		"permit":         func(x *ins01LaunchRequest) { x.permit = hash([]byte("another scope")) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := r
			change(&bad)
			if bad.authorized() {
				t.Fatal("approved inputs changed")
			}
		})
	}
}
