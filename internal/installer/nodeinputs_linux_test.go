//go:build linux

package installer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// nodeInputsFixture writes what a split-service installer configuration names
// below a private directory: a protected node configuration and two public CA
// files. The enrollment ticket it names does not exist: pinning must never
// read it.
func nodeInputsFixture(t *testing.T) (Config, Snapshot, map[string][]byte) {
	t.Helper()
	dir := privateParent(t)
	files := map[string][]byte{}
	for _, name := range []string{"server-ca.pem", "node-ca.pem"} {
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
		der, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if e != nil {
			t.Fatal(e)
		}
		b := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		if e = os.WriteFile(filepath.Join(dir, name), b, 0644); e != nil {
			t.Fatal(e)
		}
		files[name] = b
	}
	node, e := json.Marshal(map[string]string{"server_url": "https://cp.example", "server_ca_file": filepath.Join(dir, "server-ca.pem"), "node_ca_file": filepath.Join(dir, "node-ca.pem"), "ticket_file": filepath.Join(dir, "absent-ticket"), "state_directory": "/var/lib/shapebox-node"})
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(dir, "node.json"), node, 0600); e != nil {
		t.Fatal(e)
	}
	files["node.json"] = node
	c := fixtureConfig()
	c.NodeConfigFile = filepath.Join(dir, "node.json")
	s := fixtureSnapshot()
	s.Status = "PreflightPassed"
	s.Artifacts = []ArtifactObservation{{Kind: c.Artifacts[0].Kind, Path: c.Artifacts[0].Path, SHA256: c.Artifacts[0].SHA256, SizeBytes: 10}}
	return c, s, files
}

// PinNodeInputs pins exactly the node-agent inputs a split-service plan
// records (serviceinstall.BuildPlan): the normalized configuration, the
// node-agent artifact and the SHA-256 of the node configuration and of each
// CA, and never reads the enrollment ticket.
func TestPinNodeInputsPinsWhatTheSplitPlanRecords(t *testing.T) {
	c, s, files := nodeInputsFixture(t)
	in, e := PinNodeInputs(context.Background(), c, s)
	if e != nil {
		t.Fatal(e)
	}
	dir := filepath.Dir(c.NodeConfigFile)
	want := NodeInputs{Config: c, Agent: c.Artifacts[0], NodeConfigSource: c.NodeConfigFile, NodeConfigSHA256: digestBytes(files["node.json"]),
		ServerCA: Artifact{"server-ca", filepath.Join(dir, "server-ca.pem"), digestBytes(files["server-ca.pem"])},
		NodeCA:   Artifact{"node-ca", filepath.Join(dir, "node-ca.pem"), digestBytes(files["node-ca.pem"])}}
	got, _ := json.Marshal(in)
	exp, _ := json.Marshal(want)
	if string(got) != string(exp) {
		t.Fatalf("pinned inputs\n got %s\nwant %s", got, exp)
	}
}

func TestPinNodeInputsRefusals(t *testing.T) {
	ctx := context.Background()
	for name, mutate := range map[string]func(t *testing.T, c *Config, s *Snapshot){
		"blocked snapshot":   func(_ *testing.T, _ *Config, s *Snapshot) { s.Status = "Blocked" },
		"needs reboot":       func(_ *testing.T, _ *Config, s *Snapshot) { s.Status = "NeedsReboot" },
		"no node config":     func(_ *testing.T, c *Config, _ *Snapshot) { c.NodeConfigFile = "" },
		"unit-unsafe data":   func(_ *testing.T, c *Config, s *Snapshot) { c.DataDir = "/var/lib/with space"; s.DataDir = c.DataDir },
		"specifier in data":  func(_ *testing.T, c *Config, s *Snapshot) { c.DataDir = "/var/lib/%n"; s.DataDir = c.DataDir },
		"no node-agent":      func(_ *testing.T, c *Config, s *Snapshot) { c.Artifacts[0].Kind = "other"; s.Artifacts[0].Kind = "other" },
		"public node config": func(t *testing.T, c *Config, _ *Snapshot) { chmod(t, c.NodeConfigFile, 0644) },
		"invalid node config": func(t *testing.T, c *Config, _ *Snapshot) {
			if e := os.WriteFile(c.NodeConfigFile, []byte(`{"server_url":"http://cp.example"}`), 0600); e != nil {
				t.Fatal(e)
			}
		},
		"CA not PEM": func(t *testing.T, c *Config, _ *Snapshot) {
			if e := os.WriteFile(filepath.Join(filepath.Dir(c.NodeConfigFile), "node-ca.pem"), []byte("not a certificate\n"), 0644); e != nil {
				t.Fatal(e)
			}
		},
		"CA group-writable": func(t *testing.T, c *Config, _ *Snapshot) {
			chmod(t, filepath.Join(filepath.Dir(c.NodeConfigFile), "server-ca.pem"), 0664)
		},
		"CA symlink": func(t *testing.T, c *Config, _ *Snapshot) {
			ca := filepath.Join(filepath.Dir(c.NodeConfigFile), "server-ca.pem")
			if e := os.Rename(ca, ca+".real"); e != nil {
				t.Fatal(e)
			}
			if e := os.Symlink(ca+".real", ca); e != nil {
				t.Fatal(e)
			}
		},
		"CA over bound": func(t *testing.T, c *Config, _ *Snapshot) {
			ca := filepath.Join(filepath.Dir(c.NodeConfigFile), "node-ca.pem")
			b, _ := os.ReadFile(ca)
			if e := os.WriteFile(ca, append(b, []byte(strings.Repeat("#", 16384))...), 0644); e != nil {
				t.Fatal(e)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, s, _ := nodeInputsFixture(t)
			mutate(t, &c, &s)
			if _, e := PinNodeInputs(ctx, c, s); e == nil {
				t.Fatal("pinned inputs it must refuse")
			}
		})
	}
}

func chmod(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if e := os.Chmod(path, mode); e != nil {
		t.Fatal(e)
	}
}

func TestPublicPlanInputRejectsSymlinkAndBounds(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(path, []byte("public"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readPublicPlanInput(path, 3); err == nil {
		t.Fatal("accepted oversized input")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readPublicPlanInput(link, 100); err == nil {
		t.Fatal("followed public input symlink")
	}
}
