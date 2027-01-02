//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package main

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestINS01PeerForwardOffer(t *testing.T) {
	_, _, r := ins01ForwardFixture(t)
	now := time.Now()
	offer := ins01CoordinateOffer{upgradegrant.CoordinationRegistration{Forward: &r}, now.Add(27 * time.Second), now.Add(45 * time.Second)}
	if serviceinstall.INS01RollbackPair {
		if offer.valid(now) {
			t.Fatal("forward offer in rollback fixture")
		}
		return
	}
	if !offer.valid(now) {
		t.Fatal("valid offer")
	}
	for name, change := range map[string]func(*ins01CoordinateOffer){
		"empty":   func(o *ins01CoordinateOffer) { o.Registration.Forward = nil },
		"late":    func(o *ins01CoordinateOffer) { o.ReviewUntil = now },
		"long":    func(o *ins01CoordinateOffer) { o.ReviewUntil = now.Add(31 * time.Second) },
		"short":   func(o *ins01CoordinateOffer) { o.ObserveUntil = now.Add(10 * time.Second) },
		"expired": func(o *ins01CoordinateOffer) { o.ObserveUntil = r.Expires.Add(time.Second) },
		"wrong":   func(o *ins01CoordinateOffer) { o.Registration.Rollback = &upgradegrant.RollbackHeartbeatRegistration{} },
	} {
		t.Run(name, func(t *testing.T) {
			b := offer
			change(&b)
			if b.valid(now) {
				t.Fatal("invalid offer")
			}
		})
	}
}

func TestINS01PeerForwardRefusal(t *testing.T) {
	ctx, l, _ := ins01ConnectedPair(t)
	bad := &ins01Submitter{link: l}
	if _, err := bad.open(ctx, "", ""); err == nil || bad.scope.Load() != nil {
		t.Fatal("no trusted CP")
	}
	if _, err := bad.issue(ctx, serviceinstall.INS01ChildKeys{}); err == nil || l.issued.Load() {
		t.Fatal("unreviewed installer")
	}
	if bad.submit(ctx, machines.UpgradeHeartbeatEvidence{}) == nil || !bad.claimed.Load() || bad.confirmed.Load() != nil {
		t.Fatal("unreviewed observation")
	}
	if bad.submit(ctx, machines.UpgradeHeartbeatEvidence{}) == nil {
		t.Fatal("replayed observation")
	}
	if l.approveReview(ctx, ins01EligibleReview) == nil {
		t.Fatal("approved pair digest")
	}
	canceled, stop := context.WithCancel(ctx)
	stop()
	if l.exchange(canceled, func() error { t.Fatal("expired exchange"); return nil }) == nil {
		t.Fatal("expired channel")
	}
}

func TestINS01PeerIntentCustody(t *testing.T) {
	for _, repeat := range []bool{false, true} {
		name := "full"
		if repeat {
			name = "publish twice"
		}
		t.Run(name, func(t *testing.T) {
			scope, _, _ := ins01ForwardFixture(t)
			ctx, owner, op := ins01ConnectedPair(t)
			listener := ins01TestListener(t, ctx)
			live := serviceinstall.UpgradeListener{Listener: listener, Identity: op.local.ids[ins01Intent], Roots: op.peer.roots(), Peer: op.peer.pins[ins01Intent]}
			client := serviceinstall.UpgradeEndpoint{Address: listener.Addr().String(), ServerName: ins01Intent.name(), Identity: owner.local.ids[ins01Intent], Roots: owner.peer.roots(), Peer: owner.peer.pins[ins01Intent]}
			if client.Prepare(make(map[[32]byte]bool)) != nil {
				t.Fatal("intent endpoint")
			}
			pin := serviceinstall.IntentPinClient{Node: scope.Node, Plan: scope.Plan, Open: client.OpenCustody}
			dir, err := os.Open(t.TempDir())
			if err != nil {
				t.Fatal("intent directory")
			}
			defer dir.Close()
			if dir.Chmod(0700) != nil {
				t.Fatal("intent permissions")
			}
			ctx, stop := context.WithCancel(ctx)
			result := make(chan error, 1)
			go func() { defer close(result); result <- scope.serveIntent(ctx, live, dir) }()
			defer func() {
				stop()
				for range result {
				}
			}()
			digest := ins01Digest([]byte("retained commitment"))
			if pin.Publish(ctx, digest) != nil {
				t.Fatal("intent publish")
			}
			if repeat {
				if pin.Publish(ctx, digest) == nil || <-result == nil {
					t.Fatal("unexpected repeat publish")
				}
				return
			}
			// Each protected read challenges the independent intent pin
			// before and after the read. The interrupted trial performs two
			// occupied-owner reads instead of one confirmation read.
			challenges := 6
			if ins01ReportChallenges != 0 {
				if ins01InterruptMode || (ins01ReportChallenges != 6 && ins01ReportChallenges != 10) {
					t.Fatal("unexpected report challenges")
				}
				challenges += ins01ReportChallenges
			}
			if ins01InterruptMode {
				challenges = 8
				if ins01LaunchAction == "peer-crash-v1" {
					challenges += 4
				}
			}
			if ins01IntentRequests != 1+challenges {
				t.Fatal("intent request count")
			}
			for range challenges {
				current, err := pin.Current(ctx)
				if err != nil || current != digest {
					t.Fatal("intent challenge")
				}
			}
			if <-result != nil {
				t.Fatal("intent record")
			}
		})
	}
}

func TestINS01PeerIntentRecord(t *testing.T) {
	s, _, _ := ins01ForwardFixture(t)
	p := ins01StoredIntent{3, s.Node, s.Plan, ins01Digest([]byte("intent"))}
	raw, err := json.Marshal(p)
	if err != nil || !s.intentRecord(raw) || s.intentRecord(append(raw, '\n')) {
		t.Fatal("canonical record")
	}
	p.Version = 2
	other, _ := json.Marshal(p)
	if s.intentRecord(other) {
		t.Fatal("wrong pin domain")
	}
	s.Plan = ins01Digest([]byte("other"))
	if s.intentRecord(raw) {
		t.Fatal("different plan")
	}
}
