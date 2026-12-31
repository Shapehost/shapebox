//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/machines"
)

func TestINS01PeerLaunchApproval(t *testing.T) {
	id := func(c string) string { return strings.Repeat(c, 32) }
	sha := func(c string) string { return strings.Repeat(c, 64) }
	der := []byte("enrollment carried by trusted parent")
	want, other := ins01ExpectedPeerPins()
	p := ins01ParentApproval{Pair: want.pair, Completion: sha("a"), Generation: sha("c"), Node: id("d"), Actor: id("e"), Login: id("b"), Leaf: hex.EncodeToString(der), Fingerprint: ins01Digest(der)}
	q := machines.UpgradeAuthorizationInput{NodeID: p.Node, GenerationSHA256: p.Generation, InstallSHA256: p.Completion, ManifestSHA256: want.manifest, PolicyID: id("f"), ValiditySeconds: 600}
	permit := func(a *ins01ParentApproval, domain string) {
		a.Permit = ins01Digest([]byte(domain + a.Pair + a.Completion + a.Generation + a.Review))
	}
	approve := func(q machines.UpgradeAuthorizationInput) ins01ParentApproval {
		a := p
		raw, err := json.Marshal(struct {
			Actor, Class, KeySHA256, TargetPolicySHA256 string
			Proposal                                    machines.UpgradeAuthorizationInput
		}{a.Actor, "ii", sha("d"), sha("f"), q})
		if err != nil {
			t.Fatal("marshal")
		}
		a.Approval = string(raw)
		a.Review = ins01Digest(raw)
		permit(&a, want.permit)
		return a
	}
	accepted := approve(q)
	got, err := accepted.checked(p.Actor)
	if err != nil || got.Node != p.Node || got.Generation != p.Generation || got.CycleApproval != want.cycle || !bytes.Equal(got.LeafDER, der) {
		t.Fatal("positive binding")
	}
	for name, change := range map[string]func(*ins01ParentApproval){
		"actor":       func(x *ins01ParentApproval) { x.Actor = id("9") },
		"session":     func(x *ins01ParentApproval) { x.Login = x.Actor },
		"certificate": func(x *ins01ParentApproval) { x.Fingerprint = x.Generation },
		"pair":        func(x *ins01ParentApproval) { x.Pair = sha("6") },
		// Recompute the dependent values so stale hashes cannot hide a scope error.
		"other pair": func(x *ins01ParentApproval) {
			x.Pair = other.pair
			permit(x, want.permit)
		},
		"other permit": func(x *ins01ParentApproval) { permit(x, other.permit) },
		"other manifest": func(x *ins01ParentApproval) {
			a := q
			a.ManifestSHA256 = other.manifest
			*x = approve(a)
		},
		"other fixture": func(x *ins01ParentApproval) {
			a := q
			a.ManifestSHA256 = other.manifest
			*x = approve(a)
			x.Pair = other.pair
			permit(x, other.permit)
		},
		"direction": func(x *ins01ParentApproval) {
			x.Permit = ins01Digest([]byte("shapebox/ins01-eligible-proposal-test/v1\x00" + x.Pair + x.Completion + x.Generation + x.Review))
		},
		"request":  func(x *ins01ParentApproval) { x.Approval += "\n" },
		"manifest": func(x *ins01ParentApproval) { a := q; a.ManifestSHA256 = sha("a"); *x = approve(a) },
		"validity": func(x *ins01ParentApproval) { a := q; a.ValiditySeconds++; *x = approve(a) },
		"binding":  func(x *ins01ParentApproval) { a := q; a.NodeID = id("9"); *x = approve(a) },
	} {
		t.Run(name, func(t *testing.T) {
			v := accepted
			change(&v)
			if _, err := v.checked(p.Actor); err == nil {
				t.Fatal("invalid authority")
			}
		})
	}
}
func TestINS01PeerLaunchGuard(t *testing.T) {
	g := &ins01GuestGuard{lost: make(chan struct{})}
	for range 2 {
		if g.proof(context.Background()) == nil {
			t.Fatal("empty guard")
		}
	}
	select {
	case <-g.lost:
	default:
		t.Fatal("loss not permanent")
	}
	if _, err := ins01ProtectGuest(t.Context(), nil); err == nil {
		t.Fatal("untrusted supervisor")
	}
	if ins01PeerProgram(ins01Installed, "peer-coordinate-v1") || ins01PeerProgram(ins01Operator, "other") {
		t.Fatal("unexpected application")
	}
}
