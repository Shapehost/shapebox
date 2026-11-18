package executiongrant

import (
	"strings"
	"testing"
	"time"
)

func TestExecJobScopesAreDistinctAndBound(t *testing.T) {
	raw, e := GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	s, e := NewSigner(raw)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	hash, generation := strings.Repeat("a", 64), strings.Repeat("b", 64)
	start, job := strings.Repeat("c", 32), strings.Repeat("d", 32)
	scopes := []string{ExecJobStartScope, ExecJobObserveScope, ExecJobCancelScope}
	for _, scope := range scopes {
		g, e := s.SignExecJob(scope, hash, "node", generation, start, job, now)
		if e != nil {
			t.Fatal(scope, e)
		}
		if e = VerifyExecJobFor(s.PublicKey(), g, scope, hash, "node", generation, start, job, now); e != nil {
			t.Fatal(scope, e)
		}
		for _, other := range scopes {
			if other != scope && VerifyExecJobFor(s.PublicKey(), g, other, hash, "node", generation, start, job, now) == nil {
				t.Fatalf("%s grant accepted as %s", scope, other)
			}
		}
		// A job grant never authorizes the bounded 30-second exec.
		if VerifyExecFor(s.PublicKey(), g, hash, "node", generation, start, job, now) == nil {
			t.Fatal("job grant accepted by bounded exec", scope)
		}
		for _, field := range []string{"hash", "node", "generation", "start", "job"} {
			h, n, gen, o, j := hash, "node", generation, start, job
			switch field {
			case "hash":
				h = strings.Repeat("e", 64)
			case "node":
				n = "other"
			case "generation":
				gen = strings.Repeat("e", 64)
			case "start":
				o = strings.Repeat("e", 32)
			case "job":
				j = strings.Repeat("e", 32)
			}
			if VerifyExecJobFor(s.PublicKey(), g, scope, h, n, gen, o, j, now) == nil {
				t.Fatal("binding ignored", scope, field)
			}
		}
		if VerifyExecJobFor(s.PublicKey(), g, scope, hash, "node", generation, start, job, now.Add(MaxLifetime)) == nil {
			t.Fatal("expired job grant accepted", scope)
		}
	}
	exec, e := s.SignExec(hash, "node", generation, start, job, now)
	if e != nil {
		t.Fatal(e)
	}
	for _, scope := range scopes {
		if VerifyExecJobFor(s.PublicKey(), exec, scope, hash, "node", generation, start, job, now) == nil {
			t.Fatal("bounded exec grant accepted as job", scope)
		}
	}
	if _, e = s.SignExecJob(ExecScope, hash, "node", generation, start, job, now); e == nil {
		t.Fatal("job signer accepted a foreign scope")
	}
	if ExecJobScope("start") != ExecJobStartScope || ExecJobScope("observe") != ExecJobObserveScope || ExecJobScope("cancel") != ExecJobCancelScope || ExecJobScope("exec") != "" {
		t.Fatal("action scope mapping")
	}
}
