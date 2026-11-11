package executiongrant

import (
	"strings"
	"testing"
	"time"
)

func TestDeletionScopeCannotAuthorizeStartOrAnotherDelete(t *testing.T) {
	raw, e := GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	s, e := NewSigner(raw)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	hash := strings.Repeat("a", 64)
	generation := strings.Repeat("b", 64)
	op := strings.Repeat("c", 32)
	deletion := strings.Repeat("d", 32)
	grant, e := s.SignDelete(hash, "node", generation, op, deletion, now)
	if e != nil {
		t.Fatal(e)
	}
	if e = VerifyDeleteFor(s.PublicKey(), grant, hash, "node", generation, op, deletion, now); e != nil {
		t.Fatal(e)
	}
	if e = VerifyFor(s.PublicKey(), grant, hash, "node", generation, op, now); e == nil {
		t.Fatal("delete grant authorized start")
	}
	if e = VerifyDeleteFor(s.PublicKey(), grant, hash, "node", generation, op, strings.Repeat("e", 32), now); e == nil {
		t.Fatal("grant authorized another deletion")
	}
	start, e := s.Sign(hash, "node", generation, op, now)
	if e != nil {
		t.Fatal(e)
	}
	if e = VerifyDeleteFor(s.PublicKey(), start, hash, "node", generation, op, deletion, now); e == nil {
		t.Fatal("start grant authorized deletion")
	}
}
