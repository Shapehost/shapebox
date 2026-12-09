package nodeclient

import (
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/nodepki"
	"os"
	"path/filepath"
	"testing"
)

func TestIdentityPersistsAndExcludesConcurrentAgent(t *testing.T) {
	ca, _, err := nodepki.GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	if err = os.WriteFile(caPath, ca, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{ServerURL: "https://127.0.0.1:18444", ServerCAFile: caPath, NodeCAFile: caPath, TicketFile: filepath.Join(dir, "ticket"), StateDirectory: filepath.Join(dir, "state")}
	first, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	key := string(first.state.KeyPEM)
	csr := string(first.state.CSRPEM)
	if other, err := Open(cfg); err == nil {
		other.Close()
		t.Fatal("concurrent agent admitted")
	}
	first.Close()
	second, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if string(second.state.KeyPEM) != key || string(second.state.CSRPEM) != csr {
		t.Fatal("identity changed after restart")
	}
	if err = second.Heartbeat(context.Background()); err == nil {
		t.Fatal("unenrolled heartbeat accepted")
	}
	second.Close()
	cfg.ServerURL = "https://127.0.0.2:18444"
	if c, err := Open(cfg); err == nil {
		c.Close()
		t.Fatal("identity reused for other control plane")
	}
}
func TestConfigRejectsHTTPAndExtraFields(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	for _, raw := range []string{`{"server_url":"http://127.0.0.1:80"}`, `{"unexpected":true}`} {
		if err := os.WriteFile(p, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadConfig(p); err == nil {
			t.Fatal("unsafe config accepted")
		}
	}
}
func TestSaveIsPrivateAndSequenceSurvives(t *testing.T) {
	ca, _, err := nodepki.GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	if err = os.WriteFile(caPath, ca, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{ServerURL: "https://127.0.0.1:18444", ServerCAFile: caPath, NodeCAFile: caPath, TicketFile: filepath.Join(dir, "ticket"), StateDirectory: filepath.Join(dir, "state")}
	c, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c.state.Sequence = 9
	if err = c.save(); err != nil {
		t.Fatal(err)
	}
	c.Close()
	info, err := os.Stat(filepath.Join(cfg.StateDirectory, "identity.json"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("identity is not private", err)
	}
	data, err := os.ReadFile(filepath.Join(cfg.StateDirectory, "identity.json"))
	if err != nil {
		t.Fatal(err)
	}
	var saved state
	if err = json.Unmarshal(data, &saved); err != nil || saved.Sequence != 9 {
		t.Fatal("sequence not durable", err)
	}
}
