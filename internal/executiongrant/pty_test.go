package executiongrant

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestPTYGrantsRejectEveryOtherScopeAndMixedIdentity(t *testing.T) {
	key, e := GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	s, e := NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	hash, generation, op, id := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 32), strings.Repeat("d", 32)
	grants := map[string]Grant{}
	for _, scope := range []string{Scope, StopScope, DeleteScope, ExecScope, FileScope, PTYScope, PTYDiscoveryScope} {
		var g Grant
		switch scope {
		case Scope:
			g, e = s.Sign(hash, "node", generation, op, now)
		case StopScope:
			g, e = s.SignStop(hash, "node", generation, op, id, now)
		case DeleteScope:
			g, e = s.SignDelete(hash, "node", generation, op, id, now)
		case ExecScope:
			g, e = s.SignExec(hash, "node", generation, op, id, now)
		case FileScope:
			g, e = s.SignFile(hash, "node", generation, op, id, now)
		case PTYScope:
			g, e = s.SignPTY(hash, "node", generation, op, id, now)
		case PTYDiscoveryScope:
			g, e = s.SignPTYDiscovery(hash, "node", generation, op, now)
		}
		if e != nil {
			t.Fatal(scope, e)
		}
		grants[scope] = g
	}
	checks := map[string]func(Grant) error{
		Scope:             func(g Grant) error { return VerifyFor(s.PublicKey(), g, hash, "node", generation, op, now) },
		StopScope:         func(g Grant) error { return VerifyStopFor(s.PublicKey(), g, hash, "node", generation, op, id, now) },
		DeleteScope:       func(g Grant) error { return VerifyDeleteFor(s.PublicKey(), g, hash, "node", generation, op, id, now) },
		ExecScope:         func(g Grant) error { return VerifyExecFor(s.PublicKey(), g, hash, "node", generation, op, id, now) },
		FileScope:         func(g Grant) error { return VerifyFileFor(s.PublicKey(), g, hash, "node", generation, op, id, now) },
		PTYScope:          func(g Grant) error { return VerifyPTYFor(s.PublicKey(), g, hash, "node", generation, op, id, now) },
		PTYDiscoveryScope: func(g Grant) error { return VerifyPTYDiscoveryFor(s.PublicKey(), g, hash, "node", generation, op, now) },
	}
	for scope, g := range grants {
		for target, check := range checks {
			if (check(g) == nil) != (scope == target) {
				t.Fatalf("scope %s accepted as %s", scope, target)
			}
		}
		for _, field := range []string{"file", "exec", "stop", "delete", "pty"} {
			p := g.Payload
			switch field {
			case "file":
				if scope == FileScope {
					continue
				}
				p.FileOperationID = id
			case "exec":
				if scope == ExecScope {
					continue
				}
				p.ExecOperationID = id
			case "stop":
				if scope == StopScope {
					continue
				}
				p.StopOperationID = id
			case "delete":
				if scope == DeleteScope {
					continue
				}
				p.DeleteOperationID = id
			case "pty":
				if scope == PTYScope {
					continue
				}
				p.PTYSessionID = id
			}
			if validPayload(p) {
				t.Fatalf("scope %s accepted extra %s ID", scope, field)
			}
		}
	}
	if _, e = s.SignPTY(hash, "node", generation, op, "", now); e == nil {
		t.Fatal("sessionless PTY grant accepted")
	}
	for _, scope := range []string{PTYScope, PTYDiscoveryScope} {
		g := grants[scope]
		if Verify(s.PublicKey(), g, now.Add(MaxLifetime)) == nil || Verify(s.PublicKey(), g, now.Add(-6*time.Second)) == nil {
			t.Fatal("invalid grant time accepted")
		}
		for _, mutate := range []func(*Payload){func(p *Payload) { p.CommandSHA256 = strings.Repeat("e", 64) }, func(p *Payload) { p.NodeID = "other" }, func(p *Payload) { p.NodeGenerationSHA256 = strings.Repeat("e", 64) }, func(p *Payload) { p.OperationID = strings.Repeat("e", 32) }, func(p *Payload) { p.PTYSessionID = strings.Repeat("e", 32) }} {
			bad := g
			mutate(&bad.Payload)
			if Verify(s.PublicKey(), bad, now) == nil {
				t.Fatal("tampered grant accepted")
			}
		}
	}
}

func TestPTYFieldPreservesAllHistoricalSignedBytes(t *testing.T) {
	type historical struct {
		FileOperationID      string    `json:"file_operation_id,omitempty"`
		ExecOperationID      string    `json:"exec_operation_id,omitempty"`
		StopOperationID      string    `json:"stop_operation_id,omitempty"`
		DeleteOperationID    string    `json:"delete_operation_id,omitempty"`
		Version              int       `json:"version"`
		Scope                string    `json:"scope"`
		KeyID                string    `json:"key_id"`
		CommandSHA256        string    `json:"command_sha256"`
		NodeID               string    `json:"node_id"`
		NodeGenerationSHA256 string    `json:"node_generation_sha256"`
		OperationID          string    `json:"operation_id"`
		IssuedAt             time.Time `json:"issued_at"`
		ExpiresAt            time.Time `json:"expires_at"`
	}
	now := time.Date(2026, 11, 13, 0, 0, 0, 0, time.UTC)
	p := Payload{Version: 1, KeyID: strings.Repeat("a", 64), CommandSHA256: strings.Repeat("b", 64), NodeID: "node", NodeGenerationSHA256: strings.Repeat("c", 64), OperationID: strings.Repeat("d", 32), IssuedAt: now, ExpiresAt: now.Add(MaxLifetime)}
	for _, scope := range []string{Scope, StopScope, DeleteScope, ExecScope, FileScope} {
		q := p
		q.Scope = scope
		id := strings.Repeat("e", 32)
		switch scope {
		case StopScope:
			q.StopOperationID = id
		case DeleteScope:
			q.DeleteOperationID = id
		case ExecScope:
			q.ExecOperationID = id
		case FileScope:
			q.FileOperationID = id
		}
		old := historical{q.FileOperationID, q.ExecOperationID, q.StopOperationID, q.DeleteOperationID, q.Version, q.Scope, q.KeyID, q.CommandSHA256, q.NodeID, q.NodeGenerationSHA256, q.OperationID, q.IssuedAt, q.ExpiresAt}
		raw, e := json.Marshal(old)
		if e != nil {
			t.Fatal(e)
		}
		expected := append([]byte(domain), raw...)
		if !validPayload(q) || !bytes.Equal(expected, signingBytes(q)) {
			t.Fatal("historical signed bytes changed", scope)
		}
	}
}

func TestPTYVerificationBindsExpectedRuntimeAndRequest(t *testing.T) {
	key, e := GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	s, e := NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	h, n, g, o, id := strings.Repeat("a", 64), "node", strings.Repeat("b", 64), strings.Repeat("c", 32), strings.Repeat("d", 32)
	session, e := s.SignPTY(h, n, g, o, id, now)
	if e != nil {
		t.Fatal(e)
	}
	discovery, e := s.SignPTYDiscovery(h, n, g, o, now)
	if e != nil {
		t.Fatal(e)
	}
	for _, field := range []string{"hash", "node", "generation", "operation", "session"} {
		hh, nn, gg, oo, ii := h, n, g, o, id
		switch field {
		case "hash":
			hh = strings.Repeat("e", 64)
		case "node":
			nn = "other"
		case "generation":
			gg = strings.Repeat("e", 64)
		case "operation":
			oo = strings.Repeat("e", 32)
		case "session":
			ii = strings.Repeat("e", 32)
		}
		if VerifyPTYFor(s.PublicKey(), session, hh, nn, gg, oo, ii, now) == nil {
			t.Fatal("PTY expected binding ignored", field)
		}
		if field != "session" && VerifyPTYDiscoveryFor(s.PublicKey(), discovery, hh, nn, gg, oo, now) == nil {
			t.Fatal("discovery expected binding ignored", field)
		}
	}
}
