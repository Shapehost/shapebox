package executiongrant

import (
	"strings"
	"testing"
	"time"
)

func TestStopScopeCannotAuthorizeStartOrAnotherStop(t *testing.T) {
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
	stop := strings.Repeat("d", 32)
	grant, e := s.SignStop(hash, "node", generation, op, stop, now)
	if e != nil {
		t.Fatal(e)
	}
	if e = VerifyStopFor(s.PublicKey(), grant, hash, "node", generation, op, stop, now); e != nil {
		t.Fatal(e)
	}
	if e = VerifyFor(s.PublicKey(), grant, hash, "node", generation, op, now); e == nil {
		t.Fatal("stop grant authorized start")
	}
	if e = VerifyStopFor(s.PublicKey(), grant, hash, "node", generation, op, strings.Repeat("e", 32), now); e == nil {
		t.Fatal("grant authorized another stop")
	}
	if e = VerifyDeleteFor(s.PublicKey(), grant, hash, "node", generation, op, stop, now); e == nil {
		t.Fatal("stop grant authorized deletion")
	}
	mixed := grant
	mixed.Payload.DeleteOperationID = stop
	if validPayload(mixed.Payload) {
		t.Fatal("mixed lifecycle scopes accepted")
	}
	start, e := s.Sign(hash, "node", generation, op, now)
	if e != nil {
		t.Fatal(e)
	}
	if e = VerifyStopFor(s.PublicKey(), start, hash, "node", generation, op, stop, now); e == nil {
		t.Fatal("start grant authorized stop")
	}
}
