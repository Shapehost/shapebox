//go:build integration && (linux || darwin)

package machines_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/userclient"
)

// Only the public dashboard certificate is shared with the operator profile.
// All three signing identities are fresh for this disposable control plane.
func upgradeProcessConfig(t *testing.T, dir, databaseURL string, nodeCert, nodeKey []byte) (configPath string, profile userclient.Config) {
	t.Helper()
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal("cannot create private control plane fixture", err)
		}
		return path
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	signing, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{
		DatabaseURLFile: write("database-url", []byte(databaseURL)),
		TLSCertFile:     write("dashboard.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		TLSKeyFile:      write("dashboard.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})),
		NodeCACertFile:  write("nodes.pem", nodeCert), NodeCAKeyFile: write("nodes.key", nodeKey),
		ExecutionSigningKeyFile: write("execution.key", signing),
		AuthenticationPolicy:    &config.AuthenticationPolicyConfig{MaxAuthAgeSeconds: 600},
	}
	// Keep the port reserved until the child configuration is complete.
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	cfg.Listen = l.Addr().String()
	cfg.ExternalOrigin = "https://" + cfg.Listen
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	configPath = write("control-plane.json", raw)
	if _, err := config.Load(configPath); err != nil {
		t.Fatal(err)
	}
	return configPath, userclient.Config{
		Origin: cfg.ExternalOrigin, CAFile: cfg.TLSCertFile, StateDirectory: filepath.Join(dir, "operator"),
	}
}
