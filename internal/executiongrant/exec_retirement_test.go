package executiongrant

import (
	"strings"
	"testing"
	"time"
)

func TestExecRetirementScopeCannotExecute(t *testing.T) {
	key, e := GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	s, e := NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	hash, gen, owner, id := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 32), strings.Repeat("d", 32)
	g, e := s.SignExecRetirement(hash, "node", gen, owner, id, now)
	if e != nil {
		t.Fatal(e)
	}
	if VerifyExecRetirementFor(s.PublicKey(), g, hash, "node", gen, owner, id, now) != nil {
		t.Fatal("retirement refused")
	}
	if VerifyExecFor(s.PublicKey(), g, hash, "node", gen, owner, id, now) == nil {
		t.Fatal("retirement grants exec")
	}
	exec, e := s.SignExec(hash, "node", gen, owner, id, now)
	if e != nil {
		t.Fatal(e)
	}
	if VerifyExecRetirementFor(s.PublicKey(), exec, hash, "node", gen, owner, id, now) == nil {
		t.Fatal("exec grants retirement")
	}
	if VerifyExecRetirementFor(s.PublicKey(), g, hash, "node", gen, owner, id, now.Add(2*time.Minute)) == nil {
		t.Fatal("expired grant")
	}
}
