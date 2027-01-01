//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package main

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"github.com/shapehost/shapebox/internal/userclient"
)

func ins01ForwardFixture(t *testing.T) (ins01PeerScope, serviceinstall.INS01ChildChannels, upgradegrant.HeartbeatRegistration) {
	t.Helper()
	ctx, l, op := ins01ConnectedPair(t)
	var keys ins01PrivateRoles
	pubs, err := keys.create()
	if err != nil {
		t.Fatal("child keys")
	}
	defer keys.close()
	b, err := l.issueChild(ctx, pubs)
	if err != nil || op.childOffer(ctx, b) != nil {
		t.Fatal("child role authentication")
	}
	s := ins01PeerScope{Node: strings.Repeat("a", 32), Plan: ins01Digest([]byte("plan")), SourceGeneration: ins01Digest([]byte("source")), Certificate: [32]byte{51}}
	if serviceinstall.INS01RollbackPair {
		s.Completion = ins01Digest([]byte("completion"))
	}
	r := upgradegrant.HeartbeatRegistration{
		HeartbeatAttempt: upgradegrant.HeartbeatAttempt{Node: s.Node, Certificate: s.Certificate,
			Expires: time.Now().UTC().Truncate(time.Second).Add(time.Minute), Sequence: 8, Generation: ins01Digest([]byte("target")),
			Pending: upgradegrant.Pending{Plan: s.Plan, Authorization: ins01Digest([]byte("authorization"))}},
		Intent: time.Now().UTC().Add(-time.Second), SourceGeneration: s.SourceGeneration,
		TargetManifest: ins01TargetManifest, TargetHelper: ins01TargetHelper}
	return s, b, r
}

func TestINS01PeerForwardReview(t *testing.T) {
	s, b, r := ins01ForwardFixture(t)
	a := upgradegrant.CoordinationRegistration{Forward: &r}
	data, err := s.review(b, a)
	if serviceinstall.INS01RollbackPair {
		if err == nil || data != nil {
			t.Fatal("forward review in rollback fixture")
		}
		return
	}
	again, e := s.review(b, a)
	var record userclient.UpgradeReview
	if err != nil || e != nil || !bytes.Equal(again, data) || json.Unmarshal(data, &record) != nil ||
		record.Version != 1 || record.Origin != ins01Origin || !record.Registration.Valid() || *record.Registration.Forward != r ||
		record.Observer != nil || record.Custodian != nil || record.Confirmation != nil || record.ConfirmationCustody != nil ||
		bytes.Contains(data, []byte("PRIVATE KEY")) {
		t.Fatal("canonical registration")
	}
	p := record.Installer
	leaf, rest := pem.Decode([]byte(p.Certificate))
	root, tail := pem.Decode([]byte(p.CA))
	if p.ServerName != ins01Installer.name() || p.Address != ins01Installer.address() ||
		p.PeerSHA256 != ins01Digest(b.Installed.Leaves[ins01Installer]) || leaf == nil || root == nil || len(tail)+len(rest) != 0 ||
		!bytes.Equal(leaf.Bytes, b.Operator.Leaves[ins01Installer]) || !bytes.Equal(root.Bytes, b.Installed.Root) {
		t.Fatal("wrong TLS role")
	}
}

func TestINS01PeerForwardDrift(t *testing.T) {
	_, other := ins01ExpectedPeerPins()
	s, b, r := ins01ForwardFixture(t)
	for name, change := range map[string]func(*upgradegrant.HeartbeatRegistration){
		"node":           func(p *upgradegrant.HeartbeatRegistration) { p.Node = strings.Repeat("b", 32) },
		"certificate":    func(p *upgradegrant.HeartbeatRegistration) { p.Certificate[5]++ },
		"source":         func(p *upgradegrant.HeartbeatRegistration) { p.SourceGeneration = p.Pending.Authorization },
		"same":           func(p *upgradegrant.HeartbeatRegistration) { p.Generation = p.SourceGeneration },
		"plan":           func(p *upgradegrant.HeartbeatRegistration) { p.Pending.Plan = p.Pending.Authorization },
		"target":         func(p *upgradegrant.HeartbeatRegistration) { p.TargetManifest = p.TargetHelper },
		"helper":         func(p *upgradegrant.HeartbeatRegistration) { p.TargetHelper = p.Generation },
		"other manifest": func(p *upgradegrant.HeartbeatRegistration) { p.TargetManifest = other.manifest },
		"other helper":   func(p *upgradegrant.HeartbeatRegistration) { p.TargetHelper = other.helper },
		"stale": func(p *upgradegrant.HeartbeatRegistration) {
			p.Intent = time.Now().Add(-time.Hour)
			p.Expires = time.Now().Add(-time.Minute).Truncate(time.Second)
		},
		"future": func(p *upgradegrant.HeartbeatRegistration) { p.Intent = time.Now().Add(10 * time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			c := r
			change(&c)
			if !c.Valid() {
				t.Fatal("need structurally valid negative fixture")
			}
			if data, err := s.review(b, upgradegrant.CoordinationRegistration{Forward: &c}); err == nil || data != nil {
				t.Fatal("accepted drift")
			}
		})
	}
	if _, err := s.review(b, upgradegrant.CoordinationRegistration{}); err == nil {
		t.Fatal("missing registration")
	}
	b.Installed.Leaves[ins01Installer] = b.Installed.Leaves[ins01Observer]
	if _, err := s.review(b, upgradegrant.CoordinationRegistration{Forward: &r}); err == nil {
		t.Fatal("wrong installer certificate")
	}
}
