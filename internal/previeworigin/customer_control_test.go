package previeworigin

import (
	"strings"
	"testing"
)

func controlFixture() customerControlScope {
	return customerControlScope{
		installation: [32]byte{1}, binding: strings.Repeat("a", 32), generation: 1,
		base: customerBase{project: strings.Repeat("b", 32), origin: "https://apps.example.net:8443"},
	}
}

func TestCustomerControlBinding(t *testing.T) {
	const dashboard = "https://example.com"
	scope := controlFixture()
	issue := func() customerChallenge {
		t.Helper()
		c, err := issueCustomerChallenge(dashboard, scope, 100, 160)
		if err != nil || c.name != "_shapebox-preview.apps.example.net" || c.value == "" {
			t.Fatal("invalid challenge", err)
		}
		return c
	}
	c, next := issue(), issue()
	if c.value == next.value {
		t.Fatal("repeated challenge")
	}
	answer := customerTXTObservation{name: c.name, values: []string{c.value}, authoritative: true, observedAt: 101}
	refuse := func(scope customerControlScope, a customerTXTObservation, now int64) {
		t.Helper()
		if got, err := c.verify(scope, a, now); err != ErrInvalid || got != (customerControlReceipt{}) {
			t.Fatal("unexpected proof")
		}
	}
	for _, change := range []func(*customerControlScope){
		func(s *customerControlScope) { s.installation[0]++ },
		func(s *customerControlScope) { s.base.project = strings.Repeat("c", 32) },
		func(s *customerControlScope) { s.binding = strings.Repeat("d", 32) },
		func(s *customerControlScope) { s.generation++ },
		func(s *customerControlScope) { s.base.origin = "https://apps.example.net" },
		func(s *customerControlScope) { s.base.origin = "https://other.example.net:8443" },
	} {
		current := scope
		change(&current)
		refuse(current, answer, 102)
	}
	for _, change := range []func(*customerTXTObservation){
		func(a *customerTXTObservation) { a.name = "_acme-challenge.apps.example.net" },
		func(a *customerTXTObservation) { a.name = "_shapebox-preview.other.example.net" },
		func(a *customerTXTObservation) { a.values = nil },
		func(a *customerTXTObservation) { a.values = []string{next.value} },
		func(a *customerTXTObservation) { a.values = []string{c.value, c.value} },
		func(a *customerTXTObservation) { a.authoritative = false },
		func(a *customerTXTObservation) { a.aliased = true },
		func(a *customerTXTObservation) { a.observedAt = 99 },
		func(a *customerTXTObservation) { a.observedAt = 103 },
	} {
		bad := answer
		change(&bad)
		refuse(scope, bad, 102)
	}
	expired := issue()
	late := answer
	late.values = []string{expired.value}
	if got, err := expired.verify(scope, late, 160); err != ErrInvalid || got != (customerControlReceipt{}) {
		t.Fatal("accepted at expiry")
	}
	if _, err := next.verify(scope, answer, 102); err != ErrInvalid {
		t.Fatal("old answer accepted for new challenge")
	}
	// Copying the public instructions and comparison function cannot
	// multiply successful comparisons, even under concurrent delivery.
	copyOf := c
	results := make(chan customerControlReceipt, 2)
	for _, handle := range []customerChallenge{c, copyOf} {
		go func() {
			r, err := handle.verify(scope, answer, 159)
			if err != nil && err != ErrInvalid {
				t.Error(err)
			}
			results <- r
		}()
	}
	a, b := <-results, <-results
	if a == (customerControlReceipt{}) {
		a, b = b, a
	}
	if a.scope != scope || a.observedAt != 101 || a.verifiedAt != 159 || a.digest == [32]byte{} || b != (customerControlReceipt{}) {
		t.Fatal("expected exactly one verification receipt")
	}
	refuse(scope, answer, 159)
}

func TestCustomerControlInvalidScope(t *testing.T) {
	const dashboard = "https://example.com"
	for _, change := range []func(*customerControlScope){
		func(s *customerControlScope) { s.installation = [32]byte{} },
		func(s *customerControlScope) { s.base.project = "" },
		func(s *customerControlScope) { s.binding = "" },
		func(s *customerControlScope) { s.generation = 0 },
		func(s *customerControlScope) { s.base.origin = "https://apps.example.com" },
		func(s *customerControlScope) { s.base.origin = "https://apps.example.net/" },
	} {
		s := controlFixture()
		change(&s)
		if c, err := issueCustomerChallenge(dashboard, s, 100, 160); err == nil || c.verify != nil {
			t.Fatal("issued for invalid binding")
		}
	}
	for _, times := range [][2]int64{{0, 100}, {100, 100}, {100, 99}} {
		if c, err := issueCustomerChallenge(dashboard, controlFixture(), times[0], times[1]); err == nil || c.verify != nil {
			t.Fatal("issued outside a positive interval")
		}
	}
}
