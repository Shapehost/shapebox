//go:build integration

package nodeteardown

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"os"
	"strconv"
	"testing"

	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/teardownproof/jointtest"
	"golang.org/x/sys/unix"
)

// Check the original boot's DATA and the service-owned state on each
// reviewer startup. No private identity bytes cross the fixture boundary.
func jointClientPin(t *testing.T, ctx context.Context, f *fixture, node string) jointtest.ClientPin {
	t.Helper()
	layout := serviceinstall.TeardownLayoutOf(f.ip)
	lock, err := f.env.Lock(layout.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := lock.Close(); err != nil {
			t.Fatal(err)
		}
	}()
	fs, err := openFS(f.env.Root, f.env.RootUID)
	if err != nil {
		t.Fatal(err)
	}
	defer fs.close()
	fs.owned = map[string]uint32{layout.State: serviceinstall.UID}
	p := planner{ctx: ctx, fs: fs, env: f.env, layout: layout}
	p.env.heldData = lock.(*os.File)
	s := f.ip.Snapshot
	host := Host{DataDir: s.DataDir, DataDevice: s.DataDevice, DataInode: s.DataInode, MountID: s.MountID}
	if !p.installationLockMatches(host) {
		t.Fatal("expected original DATA lock for client review")
	}

	readConfig := func(path string) []byte {
		t.Helper()
		o, err := fs.lookup(path)
		if err != nil {
			t.Fatal(err)
		}
		defer o.close()
		if o.st.Mode != unix.S_IFREG|0600 || o.st.Uid != 0 || o.st.Gid != 0 || o.st.Nlink != 1 {
			t.Fatal("unexpected client configuration ownership", path)
		}
		raw, err := o.readAll(maxConfigFile)
		if err != nil {
			t.Fatal("cannot read protected client configuration", path)
		}
		return raw
	}
	const config = serviceinstall.TeardownConfigRoot
	caPEM := readConfig(config + "/node-ca.pem")
	if sum(caPEM) != f.ip.NodeCA.SHA256 || sum(readConfig(config+"/server-ca.pem")) != f.ip.ServerCA.SHA256 {
		t.Fatal("installed CA differs from original plan")
	}
	source := readConfig(f.ip.NodeConfig.Path)
	derived, err := serviceinstall.DeriveTeardownFile(f.ip, config+"/node.json", source)
	var cfg nodeclient.Config
	if err != nil || !bytes.Equal(derived, readConfig(config+"/node.json")) ||
		json.Unmarshal(source, &cfg) != nil || cfg.ExpectedNodeID != node ||
		cfg.ServerCAFile != f.ip.ServerCA.Path || cfg.NodeCAFile != f.ip.NodeCA.Path {
		t.Fatal("client configuration differs from original installation")
	}

	path := layout.State + "/identity.json"
	observe := func() *observed {
		t.Helper()
		o, err := fs.lookup(path)
		if err != nil {
			t.Fatal(err)
		}
		var parent unix.Stat_t
		mount, e := statxMountID(o.fd, "")
		if e != nil || strconv.FormatUint(mount, 10) != host.MountID ||
			unix.Fstat(o.parent, &parent) != nil || parent.Mode != unix.S_IFDIR|0700 ||
			parent.Uid != serviceinstall.UID || parent.Gid != serviceinstall.GID ||
			o.st.Mode != unix.S_IFREG|0600 || o.st.Nlink != 1 || o.st.Uid != serviceinstall.UID || o.st.Gid != serviceinstall.GID {
			o.close()
			t.Fatal("unexpected service identity ownership or mount")
		}
		return o
	}
	o := observe()
	defer o.close()
	raw, err := o.readAll(maxIdentity)
	if err != nil {
		t.Fatal("cannot read installed client identity")
	}
	defer clear(raw)
	pin, ok := jointIdentityPin(raw, caPEM, node, cfg.ServerURL, f.ip.ServerCA.SHA256)
	after := observe()
	defer after.close()
	if !ok || !sameInventoryFleet(o.st, after.st) || !p.installationLockMatches(host) {
		t.Fatal("invalid or changed client identity")
	}
	return pin
}

// Only the canonical state immediately after nodeclient.EnsureEnrolled is
// in scope. Rotation and qualification records require separate review.
type jointClientState struct {
	KeyPEM         []byte `json:"key_pem"`
	CSRPEM         []byte `json:"csr_pem"`
	CertificatePEM []byte `json:"certificate_pem"`
	NodeID         string `json:"node_id"`
	Sequence       int64  `json:"sequence"`
	ServerURL      string `json:"server_url"`
	ServerCAHash   string `json:"server_ca_sha256"`
	NodeCAHash     string `json:"node_ca_sha256"`
}

func jointIdentityPin(raw, caPEM []byte, node, serverURL, serverCAHash string) (jointtest.ClientPin, bool) {
	var zero jointtest.ClientPin
	var state jointClientState
	err := json.Unmarshal(raw, &state)
	defer clear(state.KeyPEM)
	if err != nil || state.NodeID != node || len(node) != 32 || state.Sequence != 0 || state.NodeCAHash != sum(caPEM) ||
		state.ServerURL != serverURL || state.ServerCAHash != serverCAHash {
		return zero, false
	}
	canonical, err := json.Marshal(state)
	defer clear(canonical)
	if err != nil || !bytes.Equal(raw, canonical) {
		return zero, false
	}
	ca, err := nodepki.ParseCA(caPEM)
	if err != nil {
		return zero, false
	}
	csr, err := nodepki.ParseCSR(state.CSRPEM)
	if err != nil {
		return zero, false
	}
	pair, err := tls.X509KeyPair(state.CertificatePEM, state.KeyPEM)
	if err != nil || len(pair.Certificate) != 1 {
		return zero, false
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.IsCA || len(leaf.URIs) != 1 || leaf.URIs[0].String() != "spiffe://shapebox/nodes/"+node ||
		!bytes.Equal(leaf.RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) {
		return zero, false
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err = leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return zero, false
	}
	return jointtest.ClientPin{NodeID: node, Certificate: sha256.Sum256(leaf.Raw), CSR: sha256.Sum256(csr.Raw)}, true
}

func TestJointClientIdentityPin(t *testing.T) {
	const node = "0123456789abcdef0123456789abcdef"
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ca, key, err := nodepki.GenerateCA()
	must(err)
	defer clear(key)
	issuer, err := nodepki.NewIssuer(ca, key)
	must(err)
	private, request, err := nodepki.GenerateAgentCSR()
	must(err)
	defer clear(private)
	csr, err := nodepki.ParseCSR(request)
	must(err)
	cert, _, err := issuer.Issue(csr, node, "lab")
	must(err)
	state := jointClientState{NodeID: node, KeyPEM: private, CSRPEM: request, CertificatePEM: cert, NodeCAHash: sum(ca), ServerURL: "https://127.0.0.1", ServerCAHash: sum([]byte("test server"))}
	raw := dvJSON(t, state)
	defer clear(raw)
	if pin, ok := jointIdentityPin(raw, ca, node, state.ServerURL, state.ServerCAHash); !ok || pin.NodeID != node || pin.CSR != sha256.Sum256(csr.Raw) || pin.Certificate == [32]byte{} {
		t.Fatal("original client identity refused")
	}
	otherKey, otherCSR, err := nodepki.GenerateAgentCSR()
	must(err)
	defer clear(otherKey)
	otherCA, otherIssuer, err := nodepki.GenerateCA()
	must(err)
	defer clear(otherIssuer)
	for _, name := range []string{"private key", "CSR", "leaf node", "CA", "server URL", "server CA", "duplicate node"} {
		t.Run(name, func(t *testing.T) {
			changed, root, expected := state, ca, node
			switch name {
			case "server URL":
				changed.ServerURL = "https://127.0.0.1:8080"
			case "server CA":
				changed.ServerCAHash = sum([]byte("other server"))
			case "private key":
				changed.KeyPEM = otherKey
			case "CSR":
				changed.CSRPEM = otherCSR
			case "leaf node":
				expected = "1123456789abcdef0123456789abcdef"
				changed.NodeID = expected
			case "CA":
				root = otherCA
				changed.NodeCAHash = sum(root)
			}
			b := dvJSON(t, changed)
			if name == "duplicate node" {
				next := append([]byte(`{"node_id":"foreign",`), b[1:]...)
				clear(b)
				b = next
			}
			defer clear(b)
			if pin, ok := jointIdentityPin(b, root, expected, state.ServerURL, state.ServerCAHash); ok || pin != (jointtest.ClientPin{}) {
				t.Fatal("changed identity disclosed a pin")
			}
		})
	}
}
