//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"
)

func ins01KeyFixture() INS01ChildKeys {
	var keys INS01ChildKeys
	for i := range keys {
		keys[i] = bytes.Repeat([]byte{byte(i + 1)}, ed25519.PublicKeySize)
	}
	return keys
}

func TestINS01ExchangeRoles(t *testing.T) {
	keys := ins01KeyFixture()
	var p INS01ChildChannels
	for i, r := range []*INS01PublicPeer{&p.Installed, &p.Operator} {
		r.Pair = ins01LaunchPair
		r.Side = []string{"192.0.2.1", "192.0.2.2"}[i]
		r.Root = []byte{byte(i)}
		for j := range r.Leaves {
			r.Leaves[j] = []byte{byte(i + 1), byte(j + 1)}
		}
	}
	if !keys.valid() || !p.bounded(ins01LaunchPair) {
		t.Fatal("valid public envelope refused")
	}
	for _, bad := range []ed25519.PublicKey{nil, keys[0], make([]byte, 32), keys[1][:31]} {
		k := keys
		k[2] = bad
		if k.valid() {
			t.Fatal("accepted invalid child key")
		}
	}
	for _, bad := range [][]byte{nil, p.Installed.Root, p.Operator.Leaves[2], make([]byte, 4097)} {
		c := p
		c.Installed.Leaves[0] = bad
		if c.bounded(ins01LaunchPair) {
			t.Fatal("accepted invalid role")
		}
	}
	p.Installed, p.Operator = p.Operator, p.Installed
	if p.bounded(ins01LaunchPair) {
		t.Fatal("accepted swapped roles")
	}
}

func TestINS01ExchangeCanonical(t *testing.T) {
	v := ins01Begin{ins01InstallerDomain, ins01KeyFixture()}
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if got, e := ins01Decode[ins01Begin](raw); e != nil || !got.Keys.valid() || got.Domain != v.Domain {
		t.Fatal("cannot read exact request")
	}
	for _, bad := range [][]byte{
		nil, append(bytes.Clone(raw), ' '), []byte("null"), raw[:len(raw)-1],
		append([]byte(`{"Unknown":true,`), raw[1:]...),
		append([]byte(`{"Domain":"extra",`), raw[1:]...),
	} {
		if _, e := ins01Decode[ins01Begin](bad); e == nil {
			t.Fatal("accepted noncanonical exchange")
		}
	}
}

func TestINS01ExchangeTurns(t *testing.T) {
	ctx, a, b := ins01TestRelays(t)
	owner, child := newINS01Exchange(a), newINS01Exchange(b)
	type request struct{ Value int }
	valid := func(v request) bool { return v.Value > 0 && v.Value <= 32 }
	serve := func(step context.Context, q request) (request, error) {
		if !valid(q) {
			return request{}, ErrRecoveryRequired
		}
		return q, nil
	}
	done := make(chan error, 1)
	go func() {
		for i := 1; i <= 32; i++ {
			if err := ins01Serve(ctx, owner, i == 1, serve); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	step := func(i int) error {
		q := request{i}
		got, err := ins01Call(ctx, child, i == 1, q, valid)
		if err != nil || got != q {
			return ErrRecoveryRequired
		}
		return nil
	}
	if step(1) != nil {
		t.Fatal("first turn")
	}
	pending := make(chan error, 31)
	for i := 2; i <= 32; i++ {
		go func() { pending <- step(i) }()
	}
	for range 31 {
		if <-pending != nil {
			t.Fatal("response mismatch")
		}
	}
	if <-done != nil || owner.sequence != 32 || owner.last != child.last {
		t.Fatal("transcript mismatch")
	}
	if step(1) == nil || !child.lost.Load() {
		t.Fatal("repeated provisioning")
	}
}

func TestINS01ExchangeRefusals(t *testing.T) {
	for _, mode := range []string{"before-start", "deadline", "expired", "waiting", "mismatch", "limit", "authority"} {
		t.Run(mode, func(t *testing.T) {
			ctx, a, b := ins01TestRelays(t)
			x := newINS01Exchange(a)
			first := true
			valid := func(int) bool { return true }
			switch mode {
			case "before-start":
				first = false
			case "deadline":
				ctx = context.Background()
			case "expired":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "waiting":
				x.busy <- struct{}{}
				defer func() { <-x.busy }()
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 10*time.Millisecond)
				defer cancel()
			case "mismatch":
				done := make(chan error, 1)
				go func() {
					done <- ins01Serve(ctx, newINS01Exchange(b), true, func(context.Context, int) (int, error) { return 9, nil })
				}()
				defer func() {
					if <-done != nil {
						t.Fatal("reply delivery")
					}
				}()
				valid = func(v int) bool { return v == 8 }
			case "limit":
				x.sequence = 512
				first = false
			case "authority":
				x.relay.live = func(context.Context) bool { return false }
			}
			if _, err := ins01Call(ctx, x, first, 8, valid); err == nil || !x.lost.Load() {
				t.Fatal("exchange remained available")
			}
		})
	}
}
