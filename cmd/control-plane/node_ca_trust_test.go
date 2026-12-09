package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"go/ast"
	"go/parser"
	"go/token"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/nodepki"
)

func trustCA(t *testing.T) (*nodepki.Issuer, []byte) {
	t.Helper()
	ca, key, err := nodepki.CreateCA(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	i, err := nodepki.NewIssuer(ca, key)
	if err != nil {
		t.Fatal(err)
	}
	return i, ca
}

// nodeClientCert is a node's TLS client certificate issued by i.
func nodeClientCert(t *testing.T, i *nodepki.Issuer) tls.Certificate {
	t.Helper()
	keyPEM, csrPEM, err := nodepki.GenerateAgentCSR()
	if err != nil {
		t.Fatal(err)
	}
	csr, err := nodepki.ParseCSR(csrPEM)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, _, err := i.Issue(csr, "node-a", "pool")
	if err != nil {
		t.Fatal(err)
	}
	c, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func serverCert(t *testing.T) tls.Certificate {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "cp"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private}
}

// cpAccepts runs one TLS 1.3 handshake against the node listener settings of
// run() (ClientCAs from the trust set, VerifyClientCertIfGiven) and reports
// whether the server verified the presented node certificate.
func cpAccepts(t *testing.T, pool *x509.CertPool, client tls.Certificate) bool {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	server := tls.Server(a, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert(t)}, ClientCAs: pool, ClientAuth: tls.VerifyClientCertIfGiven})
	go func() {
		c := tls.Client(b, &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, Certificates: []tls.Certificate{client}})
		_ = c.Handshake()
		_, _ = c.Read(make([]byte, 1))
		c.Close()
	}()
	_ = a.SetDeadline(time.Now().Add(10 * time.Second))
	if err := server.Handshake(); err != nil {
		return false
	}
	return len(server.ConnectionState().VerifiedChains) > 0
}

// OPS-05 K2: the control plane accepts a node certificate under a CA only
// while that CA is in its trust set, as the active issuer or as the
// verify-only CA. A CA dropped from the set (retired) is refused at TLS,
// before any database check.
func TestNodeTLSAcceptsOnlyTrustSetMembers(t *testing.T) {
	c1, c1PEM := trustCA(t)
	c2, c2PEM := trustCA(t)
	c1Leaf, c2Leaf := nodeClientCert(t, c1), nodeClientCert(t, c2)
	set := func(active *nodepki.Issuer, verify ...[]byte) *x509.CertPool {
		trust, err := nodepki.NewTrustSet(active, verify)
		if err != nil {
			t.Fatal(err)
		}
		return trust.Pool()
	}
	for _, c := range []struct {
		name       string
		pool       *x509.CertPool
		c1Ok, c2Ok bool
	}{
		{"R0 C1 only", set(c1), true, false},
		{"R1 C1 active, C2 verify-only", set(c1, c2PEM), true, true},
		{"R2-R3 C2 active, C1 verify-only", set(c2, c1PEM), true, true},
		{"R4 C2 only", set(c2), false, true},
	} {
		if got := cpAccepts(t, c.pool, c1Leaf); got != c.c1Ok {
			t.Fatalf("%s: C1 leaf accepted=%v", c.name, got)
		}
		if got := cpAccepts(t, c.pool, c2Leaf); got != c.c2Ok {
			t.Fatalf("%s: C2 leaf accepted=%v", c.name, got)
		}
	}
}

func TestLoadNodeCATrust(t *testing.T) {
	active, activePEM := trustCA(t)
	_, otherPEM := trustCA(t)
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	trust, pems, err := loadNodeCATrust(active, nil)
	if err != nil || len(pems) != 0 || len(trust.VerifyOnly()) != 0 || trust.Issuer() != active {
		t.Fatal("no verify-only CA", err)
	}
	trust, pems, err = loadNodeCATrust(active, []string{write("old.pem", otherPEM)})
	if err != nil || len(pems) != 1 || string(pems[0]) != string(otherPEM) || len(trust.VerifyOnly()) != 1 || trust.Issuer() != active {
		t.Fatal("one verify-only CA", err)
	}
	big := append(append([]byte(nil), otherPEM...), make([]byte, nodepki.MaxPEMBytes)...)
	for name, paths := range map[string][]string{
		"missing":   {filepath.Join(dir, "absent.pem")},
		"active":    {write("active.pem", activePEM)},
		"oversized": {write("big.pem", big)},
		"two":       {write("a.pem", otherPEM), write("b.pem", activePEM)},
	} {
		if _, _, err := loadNodeCATrust(active, paths); err == nil {
			t.Fatal("accepted:", name)
		}
	}
}

func TestVerifyOnlyCASharesExecutionKey(t *testing.T) {
	active, _ := trustCA(t)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(5), Subject: pkix.Name{CommonName: "old"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := nodepki.NewTrustSet(active, [][]byte{pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})})
	if err != nil {
		t.Fatal(err)
	}
	same := base64.RawURLEncoding.EncodeToString(public)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if !verifyOnlyCASharesKey(trust, same) {
		t.Fatal("a verify-only CA with the execution key was not detected")
	}
	if verifyOnlyCASharesKey(trust, base64.RawURLEncoding.EncodeToString(other)) || verifyOnlyCASharesKey(trust, "") || verifyOnlyCASharesKey(nil, same) {
		t.Fatal("false positive")
	}
}

// Source guard for the K2 wiring in main.go (run() has no unit test, see
// TestRunWiresAuthorityReport): the trust set is built from the loaded
// issuer and cfg.NodeCAVerifyCertFiles; the node listener's ClientCAs is its
// pool; the enrollment store signs with its issuer; the execution key is
// checked against the verify-only CAs; and the restored-installation key
// check is the rotation-aware CheckKeySet, never CheckKeys.
func TestRunWiresNodeCATrust(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var run *ast.FuncDecl
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.Name == "run" {
			run = fn
		}
	}
	if run == nil {
		t.Fatal("run() not found")
	}
	assigns := map[string]bool{}
	calls := map[string]bool{}
	ast.Inspect(run.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			if len(n.Lhs) == len(n.Rhs) {
				for i := range n.Lhs {
					assigns[render(n.Lhs[i])+" = "+render(n.Rhs[i])] = true
				}
			} else if len(n.Rhs) == 1 {
				lhs := make([]string, len(n.Lhs))
				for i, l := range n.Lhs {
					lhs[i] = render(l)
				}
				assigns[strings.Join(lhs, ", ")+" = "+render(n.Rhs[0])] = true
			}
		case *ast.IfStmt:
			if a, ok := n.Init.(*ast.AssignStmt); ok && len(a.Rhs) == 1 {
				lhs := make([]string, len(a.Lhs))
				for i, l := range a.Lhs {
					lhs[i] = render(l)
				}
				assigns[strings.Join(lhs, ", ")+" = "+render(a.Rhs[0])] = true
			}
		case *ast.CallExpr:
			calls[render(n)] = true
		}
		return true
	})
	for _, want := range []string{
		"issuer, loadErr = nodepki.LoadIssuer(caPEM, keyPEM)",
		"nodeTrust, nodeVerifyOnlyPEMs, err = loadNodeCATrust(issuer, cfg.NodeCAVerifyCertFiles)",
		"nodeRoots = nodeTrust.Pool()",
		"nodeStore = enrollment.NewStore(db, nodeTrust.Issuer())",
		"server.TLSConfig.ClientCAs = nodeRoots",
		"server.TLSConfig.ClientAuth = tls.VerifyClientCertIfGiven",
	} {
		if !assigns[want] {
			t.Fatalf("run() lacks %q", want)
		}
	}
	for _, want := range []string{
		"verifyOnlyCASharesKey(nodeTrust, executionSigner.PublicKey())",
		// The restored-installation gate sees the loaded verify-only CAs:
		// with an empty list CheckKeySet is CheckKeys and never checks the
		// verify-only member against the source CA.
		"restoredAuthority(restored, nodeCAPEM, nodeVerifyOnlyPEMs, signerPublic, cfg.ExecutionRetiredPublicKeys)",
	} {
		if !calls[want] {
			t.Fatalf("run() lacks the call %q", want)
		}
	}
	// File-wide, so the check may move into a helper (as OPS-05 K1 does).
	keySet, keys := 0, 0
	ast.Inspect(file, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			if s, ok := c.Fun.(*ast.SelectorExpr); ok {
				switch s.Sel.Name {
				case "CheckKeySet":
					keySet++
					if len(c.Args) != 3 || render(c.Args[1]) != "nodeVerifyOnlyPEMs" {
						t.Fatalf("CheckKeySet is not given the verify-only CA PEMs: %s", render(c))
					}
				case "CheckKeys":
					keys++
				}
			}
		}
		return true
	})
	if keySet != 1 || keys != 0 {
		t.Fatalf("main.go calls CheckKeySet %d and CheckKeys %d times, want 1 and 0", keySet, keys)
	}
}
