package executiongrant

import (
	"strings"
	"testing"
	"time"
)

func TestExecScopeIsNonInterchangeableAndBound(t *testing.T) {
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
	start := strings.Repeat("c", 32)
	execID := strings.Repeat("d", 32)
	grant, e := s.SignExec(hash, "node", generation, start, execID, now)
	if e != nil {
		t.Fatal(e)
	}
	if e = VerifyExecFor(s.PublicKey(), grant, hash, "node", generation, start, execID, now); e != nil {
		t.Fatal(e)
	}
	if VerifyFor(s.PublicKey(), grant, hash, "node", generation, start, now) == nil || VerifyStopFor(s.PublicKey(), grant, hash, "node", generation, start, execID, now) == nil || VerifyDeleteFor(s.PublicKey(), grant, hash, "node", generation, start, execID, now) == nil {
		t.Fatal("exec authorized lifecycle mutation")
	}
	for _, kind := range []string{"start", "stop", "delete"} {
		var other Grant
		switch kind {
		case "start":
			other, e = s.Sign(hash, "node", generation, start, now)
		case "stop":
			other, e = s.SignStop(hash, "node", generation, start, execID, now)
		case "delete":
			other, e = s.SignDelete(hash, "node", generation, start, execID, now)
		}
		if e != nil {
			t.Fatal(e)
		}
		if VerifyExecFor(s.PublicKey(), other, hash, "node", generation, start, execID, now) == nil {
			t.Fatal("lifecycle authorized exec", kind)
		}
	}
	for _, field := range []string{"hash", "node", "generation", "start", "exec"} {
		h, n, g, o, x := hash, "node", generation, start, execID
		switch field {
		case "hash":
			h = strings.Repeat("e", 64)
		case "node":
			n = "other"
		case "generation":
			g = strings.Repeat("e", 64)
		case "start":
			o = strings.Repeat("e", 32)
		case "exec":
			x = strings.Repeat("e", 32)
		}
		if VerifyExecFor(s.PublicKey(), grant, h, n, g, o, x, now) == nil {
			t.Fatal("binding ignored", field)
		}
	}
	if VerifyExecFor(s.PublicKey(), grant, hash, "node", generation, start, execID, now.Add(MaxLifetime)) == nil {
		t.Fatal("expired capability accepted")
	}
	mixed := grant
	mixed.Payload.StopOperationID = execID
	if validPayload(mixed.Payload) {
		t.Fatal("mixed exec/stop accepted")
	}
	mixed = grant
	mixed.Payload.DeleteOperationID = execID
	if validPayload(mixed.Payload) {
		t.Fatal("mixed exec/delete accepted")
	}
	tampered := grant
	tampered.Payload.ExecOperationID = strings.Repeat("e", 32)
	if Verify(s.PublicKey(), tampered, now) == nil {
		t.Fatal("tampered exec identity accepted")
	}
}
