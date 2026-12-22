//go:build integration

package nodeteardown

import (
	"context"
	"crypto/sha256"
	"os"
	"testing"

	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/teardownproof/jointtest"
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
	p := planner{ctx: ctx, ip: f.ip, fs: fs, env: f.env, layout: layout}
	p.env.heldData = lock.(*os.File)
	s := f.ip.Snapshot
	host := Host{DataDir: s.DataDir, DataDevice: s.DataDevice, DataInode: s.DataInode, MountID: s.MountID}
	var result jointtest.ClientPin
	err = p.withInitialClient(ctx, host, node, func(pin initialClientPin, _ func() bool) error {
		result = jointtest.ClientPin(pin)
		return nil
	})
	if err != nil {
		t.Fatal("locked enrollment comparison", err)
	}
	return result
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
	certificate, csr, ok := nodeclient.ReviewInitialIdentity(raw, caPEM, node, serverURL, serverCAHash)
	if !ok {
		return jointtest.ClientPin{}, false
	}
	return jointtest.ClientPin{NodeID: node, Certificate: certificate, CSR: csr}, true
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
