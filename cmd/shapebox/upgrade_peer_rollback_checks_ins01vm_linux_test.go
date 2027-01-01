//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01rollback

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"github.com/shapehost/shapebox/internal/userclient"
)

func ins01RollbackFixture(t *testing.T) (ins01PeerScope, serviceinstall.INS01ChildChannels, upgradegrant.RollbackHeartbeatRegistration) {
	t.Helper()
	s, b, _ := ins01ForwardFixture(t)
	r := ins01HealthFixture()
	r.Node, r.Certificate, r.SourceGeneration = s.Node, s.Certificate, s.SourceGeneration
	r.Binding.PlanSHA256, r.Binding.FromReceiptSHA256 = s.Plan, s.Completion
	if !r.Valid() || !s.valid() {
		t.Fatal("invalid rollback fixture")
	}
	return s, b, r
}

func TestINS01PeerRollbackReview(t *testing.T) {
	s, b, r := ins01RollbackFixture(t)
	a := upgradegrant.CoordinationRegistration{Rollback: &r}
	data, err := s.review(b, a)
	again, e := s.review(b, a)
	var doc userclient.UpgradeReview
	if err != nil || e != nil || !bytes.Equal(again, data) || bytes.Contains(data, []byte("PRIVATE KEY")) ||
		json.Unmarshal(data, &doc) != nil || doc.Origin != ins01Origin || doc.Version != 2 || !doc.Registration.Valid() ||
		doc.Registration.Rollback == nil || *doc.Registration.Rollback != r {
		t.Fatal("missing canonical public review")
	}
	roles := map[ins01Role]*userclient.UpgradePeerReview{
		ins01Installer: &doc.Installer, ins01Observer: doc.Observer, ins01Custodian: doc.Custodian,
		ins01Confirmation: doc.Confirmation, ins01ReadOnly: doc.ConfirmationCustody,
	}
	names := map[ins01Role]string{ins01Installer: "installer.key", ins01Observer: "observer.key", ins01Custodian: "custodian.key",
		ins01Confirmation: "confirmation.key", ins01ReadOnly: "confirmation-custody.key"}
	for _, key := range ins01ReviewKeys() {
		role := key.role
		p := roles[role]
		server := role.name()
		if role == ins01Confirmation {
			server = ""
		}
		if p == nil || key.name != names[role] || p.ServerName != server || p.Address != role.address() ||
			p.PeerSHA256 != ins01Digest(b.Installed.Leaves[role]) {
			t.Fatal("operator review role mismatch")
		}
		leaf, rest := pem.Decode([]byte(p.Certificate))
		ca, tail := pem.Decode([]byte(p.CA))
		if leaf == nil || ca == nil || len(rest)+len(tail) != 0 || !bytes.Equal(leaf.Bytes, b.Operator.Leaves[role]) || !bytes.Equal(ca.Bytes, b.Installed.Root) {
			t.Fatal("wrong public identity")
		}
		drift := b
		drift.Operator.Leaves[role] = b.Operator.Leaves[ins01Witness]
		if _, err := s.review(drift, a); err == nil {
			t.Fatal("reused witness role")
		}
		delete(roles, role)
	}
	if len(roles) != 0 {
		t.Fatal("missing independent role")
	}
}

func TestINS01PeerRollbackDrift(t *testing.T) {
	s, b, r := ins01RollbackFixture(t)
	for name, change := range map[string]func(*upgradegrant.RollbackHeartbeatRegistration){
		"node":        func(p *upgradegrant.RollbackHeartbeatRegistration) { p.Node = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" },
		"certificate": func(p *upgradegrant.RollbackHeartbeatRegistration) { p.Certificate[8]++ },
		"plan":        func(p *upgradegrant.RollbackHeartbeatRegistration) { p.Binding.PlanSHA256 = p.Generation },
		"source":      func(p *upgradegrant.RollbackHeartbeatRegistration) { p.SourceGeneration = p.IssuerHeadSHA256 },
		"completion":  func(p *upgradegrant.RollbackHeartbeatRegistration) { p.Binding.FromReceiptSHA256 = p.IssuerHeadSHA256 },
		"future":      func(p *upgradegrant.RollbackHeartbeatRegistration) { p.RollbackIntent = p.Expires.Add(-time.Second) },
		"expired": func(p *upgradegrant.RollbackHeartbeatRegistration) {
			p.Intent = p.Intent.Add(-time.Hour)
			p.RollbackIntent = p.RollbackIntent.Add(-time.Hour)
			p.Expires = p.Expires.Add(-time.Hour)
		},
	} {
		t.Run(name, func(t *testing.T) {
			wrong := r
			change(&wrong)
			if !wrong.Valid() {
				t.Fatal("need structurally valid negative fixture")
			}
			if out, err := s.review(b, upgradegrant.CoordinationRegistration{Rollback: &wrong}); err == nil || out != nil {
				t.Fatal("registration escaped review")
			}
		})
	}
	now := time.Now()
	offer := ins01CoordinateOffer{upgradegrant.CoordinationRegistration{Rollback: &r}, now.Add(27 * time.Second), now.Add(45 * time.Second)}
	if !offer.valid(now) || offer.valid(offer.ReviewUntil) {
		t.Fatal("review deadline")
	}
	late := offer
	late.ObserveUntil = r.Expires.Add(time.Second)
	if late.valid(now) {
		t.Fatal("late observation")
	}
	late = offer
	late.ReviewUntil = now.Add(31 * time.Second)
	if late.valid(now) {
		t.Fatal("extended approval")
	}
	late = offer
	late.Registration.Forward = &upgradegrant.HeartbeatRegistration{}
	if late.valid(now) {
		t.Fatal("two directions")
	}
	s.Completion = ""
	if s.valid() {
		t.Fatal("missing original receipt")
	}
}

func TestINS01PeerRollbackEvidence(t *testing.T) {
	r := ins01HealthFixture()
	intent := "independently observed intent"
	r.RollbackIntentSHA256 = ins01Digest([]byte(intent))
	v := machines.UpgradeRollbackEvidence{Registration: r, IntentRecord: intent, TargetManifest: ins01TargetManifest, TargetHelper: ins01TargetHelper}
	e := machines.UpgradeHeartbeatEvidence{Rollback: &v}
	e.Head.HeadSHA256 = r.IssuerHeadSHA256
	if a := ins01ObservedRegistration(e); !a.Valid() || a.Rollback == nil || *a.Rollback != r {
		t.Fatal("rollback evidence")
	}
	_, other := ins01ExpectedPeerPins()
	for name, change := range map[string]func(*machines.UpgradeHeartbeatEvidence){
		"intent":         func(p *machines.UpgradeHeartbeatEvidence) { p.Rollback.IntentRecord += " " },
		"head":           func(p *machines.UpgradeHeartbeatEvidence) { p.Head.HeadSHA256 = r.Generation },
		"other manifest": func(p *machines.UpgradeHeartbeatEvidence) { p.Rollback.TargetManifest = other.manifest },
		"other helper":   func(p *machines.UpgradeHeartbeatEvidence) { p.Rollback.TargetHelper = other.helper },
		"missing":        func(p *machines.UpgradeHeartbeatEvidence) { p.Rollback = nil },
		"mixed":          func(p *machines.UpgradeHeartbeatEvidence) { p.Forward = &upgradegrant.HeartbeatRegistration{} },
	} {
		t.Run(name, func(t *testing.T) {
			copy, body := e, v
			copy.Rollback = &body
			change(&copy)
			if ins01ObservedRegistration(copy).Valid() {
				t.Fatal("unreviewed observation")
			}
		})
	}
}

func TestINS01PeerRollbackReceipt(t *testing.T) {
	r := ins01HealthFixture()
	p := ins01ParentApproval{Pair: ins01EligibleReview, Node: r.Node, Fingerprint: hex.EncodeToString(r.Certificate[:]), Completion: r.Binding.FromReceiptSHA256, Generation: r.SourceGeneration, Review: ins01Digest([]byte("grant"))}
	out := serviceinstall.INS01RollbackResult{Plan: r.Binding.PlanSHA256, Receipt: ins01Digest([]byte("receipt")), Generation: r.Generation, Inventory: ins01Digest([]byte("settled"))}
	review := ins01Digest([]byte("review"))
	v, why := ins01RollbackReceipt(p, r, out, review)
	raw, err := json.Marshal(v)
	if why != "" || err != nil || v.Rollback != out || v.Review != review || bytes.Contains(raw, []byte("Terminal")) {
		t.Fatal("wrong return protocol")
	}
	for _, bad := range []string{"", p.Pair, p.Review} {
		if _, why := ins01RollbackReceipt(p, r, out, bad); why == "" {
			t.Fatal("replayed approval")
		}
	}
	for name, change := range map[string]func(*serviceinstall.INS01RollbackResult){
		"plan":       func(x *serviceinstall.INS01RollbackResult) { x.Plan = out.Generation },
		"receipt":    func(x *serviceinstall.INS01RollbackResult) { x.Receipt = p.Completion },
		"generation": func(x *serviceinstall.INS01RollbackResult) { x.Generation = p.Generation },
		"unrelated":  func(x *serviceinstall.INS01RollbackResult) { x.Generation = out.Inventory },
		"inventory":  func(x *serviceinstall.INS01RollbackResult) { x.Inventory = "" },
	} {
		t.Run(name, func(t *testing.T) {
			wrong := out
			change(&wrong)
			if got, why := ins01RollbackReceipt(p, r, wrong, review); why == "" || got != (ins01ParentResult{}) {
				t.Fatal("invalid settlement")
			}
		})
	}
}

func TestINS01PeerRollbackMountIdentity(t *testing.T) {
	parent := ins01DirectoryID{1, 2, 3}
	source := ins01DirectoryID{1, 4, 3}
	target := ins01DirectoryID{2, 5, 6}
	bind := ins01DirectoryID{1, 4, 7}
	if !source.childOf(parent) || source.childOf(source) || bind.childOf(parent) || !bind.mountedFrom(source, target) ||
		source.mountedFrom(source, target) || target.mountedFrom(source, target) || bind.mountedFrom(source, parent) {
		t.Fatal("archive alias")
	}
	for _, bad := range []ins01DirectoryID{{1, 4, 6}, {1, 4, 0}, {1, 5, 7}, {2, 4, 7}} {
		if bad.mountedFrom(source, target) {
			t.Fatal("unrelated directory")
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	cancel()
	var h *ins01RollbackCustody
	if h.coordinate(ctx, ins01Digest(nil)) == nil || (&ins01Submitter{}).confirmedCustody() != nil {
		t.Fatal("empty custody accepted")
	}
}

func TestINS01PeerRollbackCustodyConsent(t *testing.T) {
	s, b, r := ins01RollbackFixture(t)
	doc, err := s.review(b, upgradegrant.CoordinationRegistration{Rollback: &r})
	if err != nil {
		t.Fatal("review")
	}
	review := ins01Digest(doc)
	scope, err := ins01CustodyScope(b, r, review)
	if err != nil {
		t.Fatal("custody scope")
	}
	owner := &ins01Submitter{link: &ins01Link{}}
	h := &ins01RollbackCustody{link: owner.link, scope: scope, reg: r, review: review, installed: true}
	owner.scope.Store(&s)
	owner.bundle.Store(&b)
	owner.custody.Store(h)
	owner.completion = s.Completion
	owner.grant = ins01Digest([]byte("grant"))
	owner.claimed.Store(true)
	if owner.confirmedCustody() != nil {
		t.Fatal("unconfirmed custody")
	}
	owner.confirmed.Store(&ins01CoordinateConfirmed{review})
	if owner.confirmedCustody() != h {
		t.Fatal("mismatched retained approval")
	}
	owner.confirmed.Store(&ins01CoordinateConfirmed{owner.grant})
	if owner.confirmedCustody() != nil {
		t.Fatal("replayed grant")
	}
	owner.confirmed.Store(&ins01CoordinateConfirmed{review})
	h.reg.Sequence++
	if owner.confirmedCustody() != nil {
		t.Fatal("different heartbeat")
	}
	h.reg = r
	h.closed.Store(true)
	if owner.confirmedCustody() != nil {
		t.Fatal("retired custody")
	}
}
