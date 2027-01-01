//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestINS01TimelineRejectMissingOwner(t *testing.T) {
	c, end := context.WithTimeout(t.Context(), time.Second)
	defer end()
	for _, p := range []*ins01LaunchTimeline{nil, {}, {draft: &ins01LaunchDraft{}}} {
		if p.holds(c) || p.protect(c, true) == nil {
			t.Fatal("ownerless guard accepted")
		}
		if at, err := p.intent(c); err == nil || !at.IsZero() {
			t.Fatal("fabricated time")
		}
		if at, err := p.restart(c); err == nil || !at.IsZero() {
			t.Fatal("fabricated restart")
		}
	}
}

func TestINS01TimelineWitnessRelay(t *testing.T) {
	f := newINS01WitnessFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	a, in := f.start(t, ctx, f.read)
	review := hash([]byte("canonical plan"))
	draft := &ins01LaunchDraft{in: in, authorities: a, reviewed: review, scope: upgradeLaunchScope{node: in.catalog.NodeID, forward: time.Now().Add(time.Minute)}}
	trust := in.trustDigest(hash(in.ca))
	calls := 0
	transfer := func(ctx context.Context, q ins01LaunchChallenge) (ins01LaunchAnswer, error) {
		calls++
		response, err := draft.answer(ctx, q)
		if err != nil {
			return ins01LaunchAnswer{}, err
		}
		raw, err := json.Marshal(response)
		var received ins01LaunchAnswer
		if err != nil || !canonicalUpgradeRecord(string(raw), &received) {
			return ins01LaunchAnswer{}, ErrRecoveryRequired
		}
		return received, nil
	}
	connect := func(pin string, send ins01LaunchForward) (installedObservationInput, error) {
		dst := f.in.cloneTrust()
		err := ins01InstallPublicWitnesses(&dst, review, pin, in.catalog.Witness, in.witness.Key, send)
		return dst, err
	}
	if changed, err := connect(hash([]byte(trust)), transfer); err == nil || changed.catalog.Fetch != nil || changed.witness.Fetch != nil || calls != 0 {
		t.Fatal("wrong public trust accepted")
	}
	dst, err := connect(trust, transfer)
	if err != nil || !dst.matchesInstaller(in.witness, in.catalog, in.prior, in.rows) || calls != 0 {
		t.Fatal("relay setup failed")
	}
	h, err := dst.witness.verify(ctx, dst.catalog, func(s upgradeSnapshot, _ verifyUpgradeRecords) (upgradeConsumption, error) {
		if s.NodeID != in.catalog.NodeID || s.HeadSHA256 != hash([]byte(in.catalog.Initial.Completion)) {
			return nil, ErrRecoveryRequired
		}
		return upgradeConsumption{}, nil
	}, dst.prior, dst.rows)
	if err != nil || calls != 4 || h.Count != 1 || h.SHA256 != hash([]byte(in.rows[0])) {
		t.Fatal("relay did not preserve both signed witness challenges")
	}
	if _, err := draft.answer(ctx, ins01LaunchChallenge{"issuer", review, in.catalog.NodeID, "", [32]byte{1}}); err == nil {
		t.Fatal("missing installation accepted")
	}
	for name, change := range map[string]func(*ins01LaunchAnswer){
		"nonce":          func(r *ins01LaunchAnswer) { r.Query.Nonce[0] ^= 1 },
		"ambiguous":      func(r *ins01LaunchAnswer) { r.Head = &upgradeIssuerHead{} },
		"omitted-proofs": func(r *ins01LaunchAnswer) { r.Inventory.Proofs = nil },
		"publication":    func(r *ins01LaunchAnswer) { r.Inventory.Proofs = []string{"extra"} },
		"signature":      func(r *ins01LaunchAnswer) { r.Inventory.Signature[0] ^= 1 },
	} {
		t.Run(name, func(t *testing.T) {
			broken, err := connect(trust, func(c context.Context, q ins01LaunchChallenge) (ins01LaunchAnswer, error) {
				res, e := transfer(c, q)
				if e == nil {
					change(&res)
				}
				return res, e
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := broken.catalog.current(ctx); err == nil {
				t.Fatal("changed response accepted")
			}
		})
	}
	if a.close() != nil {
		t.Fatal("unexpected authority loss")
	}
	if _, _, err := dst.catalog.current(ctx); err == nil {
		t.Fatal("closed signer replied")
	}
}
