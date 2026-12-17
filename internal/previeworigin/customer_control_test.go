package previeworigin

import (
	"errors"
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

func TestCustomerControlProof(t *testing.T) {
	const dashboard = "https://example.com"
	scope := CustomerScope{Installation: [32]byte{1}, Project: strings.Repeat("b", 32), Binding: strings.Repeat("a", 32), Origin: "https://apps.example.net:8443", Generation: 1}
	name, value, hash, err := IssueControlProof(dashboard, scope, 100, 160)
	if err != nil || name != "_shapebox-preview.apps.example.net" || value == "" || hash == [32]byte{} {
		t.Fatal("invalid challenge", err)
	}
	answer := TXTObservation{Name: name, Values: []string{value}, Authoritative: true, ObservedAt: 100}
	digest, err := CompareControlProof(dashboard, scope, 100, 160, hash, answer, 100)
	if err != nil || digest == [32]byte{} {
		t.Fatal("valid answer refused", err)
	}
	if repeated, err := CompareControlProof(dashboard, scope, 100, 160, hash, answer, 100); err != nil || repeated != digest {
		t.Fatal("pure comparison changed", err)
	}
	refuse := func(current CustomerScope, issued, expires int64, pin [32]byte, a TXTObservation, now int64) {
		t.Helper()
		if got, err := CompareControlProof(dashboard, current, issued, expires, pin, a, now); !errors.Is(err, ErrInvalid) || got != [32]byte{} {
			t.Fatal("accepted mismatched proof")
		}
	}
	for _, mutate := range []func(*CustomerScope){
		func(s *CustomerScope) { s.Installation[0]++ },
		func(s *CustomerScope) { s.Project = strings.Repeat("c", 32) },
		func(s *CustomerScope) { s.Binding = strings.Repeat("d", 32) },
		func(s *CustomerScope) { s.Generation++ },
		func(s *CustomerScope) { s.Origin = "https://apps.example.net" },
	} {
		current := scope
		mutate(&current)
		refuse(current, 100, 160, hash, answer, 101)
	}
	refuse(scope, 99, 160, hash, answer, 101)
	refuse(scope, 100, 161, hash, answer, 101)
	refuse(scope, 100, 160, hash, answer, 160)
	refuse(scope, 100, 160, [32]byte{}, answer, 101)
	bad := answer
	bad.Aliased = true
	refuse(scope, 100, 160, hash, bad, 101)
	bad = answer
	bad.Authoritative = false
	refuse(scope, 100, 160, hash, bad, 101)
	if n, v, h, err := IssueControlProof(dashboard, CustomerScope{}, 100, 160); err == nil || n != "" || v != "" || h != [32]byte{} {
		t.Fatal("issued partial challenge for invalid scope")
	}
}
