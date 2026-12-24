package machines

import (
	"bytes"
	"crypto/ed25519"
	"strings"
	"testing"
)

func TestCustomerApprovalMessage(t *testing.T) {
	nonce := [32]byte{1}
	p := customerApproval{
		Installation: [32]byte{2}, Assignment: [32]byte{3}, Receipt: [32]byte{4},
		Project: strings.Repeat("a", 32), BindingID: strings.Repeat("b", 32),
		Generation: 0x0011223344556677, InvalidThrough: 0x0001020304050607,
	}
	want := []byte("shapebox/customer-preview-approval/v1\x00")
	for _, first := range []byte{1, 2, 3, 4} {
		want = append(want, first)
		want = append(want, make([]byte, 31)...)
	}
	want = append(want, p.Project+p.BindingID...)
	want = append(want, 0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0, 1, 2, 3, 4, 5, 6, 7)
	got, err := p.message(nonce)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("unexpected v1 approval message", err)
	}
	if next, err := p.message([32]byte{9}); err != nil || bytes.Equal(got, next) {
		t.Fatal("approval did not bind the challenge", err)
	}
	for _, generation := range []int64{1, 1<<53 - 1} {
		q := p
		q.Generation, q.InvalidThrough = generation, generation-1
		if b, err := q.message(nonce); err != nil || len(b) != len(want) {
			t.Fatal("first eligible generation rejected", generation, err)
		}
		q.InvalidThrough = generation
		if b, err := q.message(nonce); err != ErrInvalid || b != nil {
			t.Fatal("invalidated generation accepted", generation, err)
		}
	}
	for name, change := range map[string]func(*customerApproval, *[32]byte){
		"nonce":             func(_ *customerApproval, n *[32]byte) { *n = [32]byte{} },
		"installation":      func(q *customerApproval, _ *[32]byte) { q.Installation = [32]byte{} },
		"assignment":        func(q *customerApproval, _ *[32]byte) { q.Assignment = [32]byte{} },
		"receipt":           func(q *customerApproval, _ *[32]byte) { q.Receipt = [32]byte{} },
		"short project":     func(q *customerApproval, _ *[32]byte) { q.Project = q.Project[1:] },
		"uppercase binding": func(q *customerApproval, _ *[32]byte) { q.BindingID = strings.ToUpper(q.BindingID) },
		"shifted boundary": func(q *customerApproval, _ *[32]byte) {
			q.Project, q.BindingID = q.Project+q.BindingID[:1], q.BindingID[1:]
		},
		"zero generation":     func(q *customerApproval, _ *[32]byte) { q.Generation, q.InvalidThrough = 0, 0 },
		"oversize generation": func(q *customerApproval, _ *[32]byte) { q.Generation = 1 << 53 },
		"negative floor":      func(q *customerApproval, _ *[32]byte) { q.InvalidThrough = -1 },
		"rolled back":         func(q *customerApproval, _ *[32]byte) { q.Generation = q.InvalidThrough - 1 },
	} {
		t.Run(name, func(t *testing.T) {
			q, n := p, nonce
			change(&q, &n)
			if b, err := q.message(n); err != ErrInvalid || b != nil {
				t.Fatal("invalid approval returned a message", err)
			}
		})
	}
}

func TestCustomerApprovalScope(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	a := customerAuthority{Key: [32]byte(pub), MinimumInvalidThrough: 3}
	nonce := [32]byte{1}
	got := customerApproval{
		Installation: [32]byte{2}, Assignment: [32]byte{3}, Receipt: [32]byte{4},
		Project: strings.Repeat("a", 32), BindingID: strings.Repeat("b", 32),
		Generation: 5, InvalidThrough: 4,
	}
	msg, err := got.message(nonce)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(key, msg)
	want := got
	want.InvalidThrough = 0 // Independently retained minimum comes from the authority.
	if !a.accepts(nonce, want, got, sig) {
		t.Fatal("refused an advanced floor with a current assignment")
	}
	for name, change := range map[string]func(*customerApproval){
		"installation": func(p *customerApproval) { p.Installation[0]++ },
		"assignment":   func(p *customerApproval) { p.Assignment[0]++ },
		"receipt":      func(p *customerApproval) { p.Receipt[0]++ },
		"project":      func(p *customerApproval) { p.Project = strings.Repeat("c", 32) },
		"binding":      func(p *customerApproval) { p.BindingID = strings.Repeat("d", 32) },
		"generation":   func(p *customerApproval) { p.Generation++ },
	} {
		t.Run(name, func(t *testing.T) {
			other := want
			change(&other)
			if a.accepts(nonce, other, got, sig) {
				t.Fatal("signed response accepted for another scope")
			}
		})
	}
	if a.accepts([32]byte{9}, want, got, sig) || a.accepts(nonce, want, got, nil) {
		t.Fatal("accepted replay or missing signature")
	}
	a.MinimumInvalidThrough = 5
	if a.accepts(nonce, want, got, sig) {
		t.Fatal("accepted withdrawn generation")
	}
}
