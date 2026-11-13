package executiongrant

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestFileScopeIsNonInterchangeableAndBound(t *testing.T) {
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
	fileID := strings.Repeat("d", 32)
	grant, e := s.SignFile(hash, "node", generation, start, fileID, now)
	if e != nil {
		t.Fatal(e)
	}
	if e = VerifyFileFor(s.PublicKey(), grant, hash, "node", generation, start, fileID, now); e != nil {
		t.Fatal(e)
	}
	if VerifyExecFor(s.PublicKey(), grant, hash, "node", generation, start, fileID, now) == nil || VerifyFor(s.PublicKey(), grant, hash, "node", generation, start, now) == nil || VerifyStopFor(s.PublicKey(), grant, hash, "node", generation, start, fileID, now) == nil || VerifyDeleteFor(s.PublicKey(), grant, hash, "node", generation, start, fileID, now) == nil {
		t.Fatal("exec authorized lifecycle mutation")
	}
	for _, kind := range []string{"start", "stop", "delete", "exec"} {
		var other Grant
		switch kind {
		case "start":
			other, e = s.Sign(hash, "node", generation, start, now)
		case "stop":
			other, e = s.SignStop(hash, "node", generation, start, fileID, now)
		case "exec":
			other, e = s.SignExec(hash, "node", generation, start, fileID, now)
		case "delete":
			other, e = s.SignDelete(hash, "node", generation, start, fileID, now)
		}
		if e != nil {
			t.Fatal(e)
		}
		if VerifyFileFor(s.PublicKey(), other, hash, "node", generation, start, fileID, now) == nil {
			t.Fatal("lifecycle authorized exec", kind)
		}
	}
	for _, field := range []string{"hash", "node", "generation", "start", "file"} {
		h, n, g, o, x := hash, "node", generation, start, fileID
		switch field {
		case "hash":
			h = strings.Repeat("e", 64)
		case "node":
			n = "other"
		case "generation":
			g = strings.Repeat("e", 64)
		case "start":
			o = strings.Repeat("e", 32)
		case "file":
			x = strings.Repeat("e", 32)
		}
		if VerifyFileFor(s.PublicKey(), grant, h, n, g, o, x, now) == nil {
			t.Fatal("binding ignored", field)
		}
	}
	if VerifyFileFor(s.PublicKey(), grant, hash, "node", generation, start, fileID, now.Add(MaxLifetime)) == nil {
		t.Fatal("expired capability accepted")
	}
	mixed := grant
	mixed.Payload.StopOperationID = fileID
	if validPayload(mixed.Payload) {
		t.Fatal("mixed exec/stop accepted")
	}
	mixed = grant
	mixed.Payload.DeleteOperationID = fileID
	if validPayload(mixed.Payload) {
		t.Fatal("mixed exec/delete accepted")
	}
	tampered := grant
	tampered.Payload.FileOperationID = strings.Repeat("e", 32)
	if Verify(s.PublicKey(), tampered, now) == nil {
		t.Fatal("tampered exec identity accepted")
	}
}

func TestFileFieldPreservesHistoricalGrantEncoding(t *testing.T) {
	type historical struct {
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
	raw, _ := GenerateKey()
	signer, _ := NewSigner(raw)
	now := time.Now().UTC()
	for _, scope := range []string{Scope, StopScope, DeleteScope, ExecScope} {
		g, e := signer.Sign(strings.Repeat("a", 64), "node", strings.Repeat("b", 64), strings.Repeat("c", 32), now)
		if e != nil {
			t.Fatal(e)
		}
		p := g.Payload
		p.Scope = scope
		switch scope {
		case StopScope:
			p.StopOperationID = strings.Repeat("d", 32)
		case DeleteScope:
			p.DeleteOperationID = strings.Repeat("d", 32)
		case ExecScope:
			p.ExecOperationID = strings.Repeat("d", 32)
		}
		if !validPayload(p) {
			t.Fatal("historical payload rejected")
		}
		old := historical{p.ExecOperationID, p.StopOperationID, p.DeleteOperationID, p.Version, p.Scope, p.KeyID, p.CommandSHA256, p.NodeID, p.NodeGenerationSHA256, p.OperationID, p.IssuedAt, p.ExpiresAt}
		expected, _ := json.Marshal(old)
		actual, _ := json.Marshal(p)
		if !bytes.Equal(expected, actual) {
			t.Fatal("historical signed bytes changed", scope)
		}
		p.FileOperationID = strings.Repeat("e", 32)
		if validPayload(p) {
			t.Fatal("mixed historical/file ID accepted", scope)
		}
	}
}
