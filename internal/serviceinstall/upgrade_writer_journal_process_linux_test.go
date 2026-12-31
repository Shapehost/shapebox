package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Only the isolated test executable knows these two roles. The publisher
// exits before the first recovery read. Neither process inherits the
// other's credentials, the admission, a journal ticket or a DATA handle.
const (
	testPublishCommand = "test-intent-pin-publisher"
	testReadCommand    = "test-intent-pin-reader"
)

var testPinExec bool

// Generate the leaf at its endpoint. The private control socket carries
// only the public leaf, scope and loopback address, never the signer.
func testPinLeaf(t *testing.T, role x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	journalOK(t, err)
	t.Cleanup(func() { clear(key) })
	now := time.Now()
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"custodian.test"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(5 * time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{role},
	}
	raw, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, key)
	journalOK(t, err)
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key}
}

type testPinHello struct {
	Node, Plan, Address string
	Leaf                []byte
}

func (h testPinHello) exchange(t *testing.T, ch net.Conn) (testPinHello, *x509.CertPool) {
	t.Helper()
	msg := upgradeJSON(t, h)
	if len(msg) > 4096 || !testPinSend(ch, msg) {
		t.Fatal("custody provisioning failed")
	}
	var peer testPinHello
	var buf [4097]byte
	n, err := ch.Read(buf[:])
	if err != nil || n >= len(buf) || !canonicalUpgradeRecord(string(buf[:n]), &peer) {
		t.Fatal("invalid custody peer")
	}
	cert, err := x509.ParseCertificate(peer.Leaf)
	journalOK(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return peer, roots
}

func testPinControl(t *testing.T, f *os.File, until time.Time) net.Conn {
	t.Helper()
	conn, err := net.FileConn(f)
	journalOK(t, err)
	t.Cleanup(func() { conn.Close() })
	journalOK(t, conn.SetDeadline(until))
	return conn
}

func testPinSend(ch net.Conn, packet []byte) bool {
	n, err := ch.Write(packet)
	return err == nil && n == len(packet)
}

func testPinSignal(ch net.Conn) byte {
	var signal [2]byte
	if n, err := ch.Read(signal[:]); n == 1 && err == nil {
		return signal[0]
	}
	return 0
}

type testPinProcess struct {
	cmd     *exec.Cmd
	control net.Conn
	waited  bool
}

func (p *testPinProcess) wait() bool {
	if p.waited {
		return false
	}
	p.waited = true
	return p.cmd.Wait() == nil
}

func startTestPin(t *testing.T, ctx context.Context, node, plan, remote, role string) (*testPinProcess, UpgradeEndpoint) {
	t.Helper()
	until, ok := ctx.Deadline()
	if !ok || upgradeReviewExpired(ctx) || role != testPublishCommand && role != testReadCommand {
		t.Fatal("missing custody deadline")
	}
	id := testPinLeaf(t, x509.ExtKeyUsageClientAuth)
	binary, err := os.Open("/proc/self/exe")
	journalOK(t, err)
	defer binary.Close()
	dir, err := os.Open(remote)
	journalOK(t, err)
	defer dir.Close()
	parent, child, err := newStageSocketPair()
	journalOK(t, err)
	defer parent.Close()
	defer func() {
		if child != nil {
			child.Close()
		}
	}()
	ch := testPinControl(t, parent, until)
	cmd := exec.CommandContext(ctx, "/proc/self/fd/3", role)
	cmd.Dir, cmd.Env = "/", []string{}
	cmd.ExtraFiles = []*os.File{binary, dir, child}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Groups: []uint32{}}, Pdeathsig: syscall.SIGKILL}
	cmd.WaitDelay = time.Second
	journalOK(t, cmd.Start())
	p := &testPinProcess{cmd: cmd, control: ch}
	t.Cleanup(func() {
		if !p.waited {
			cmd.Process.Kill()
			p.wait()
			t.Error("custody process did not finish")
		}
	})
	journalOK(t, child.Close())
	child = nil
	hello := testPinHello{Node: node, Plan: plan, Leaf: id.Certificate[0]}
	peer, roots := hello.exchange(t, ch)
	host, _, err := net.SplitHostPort(peer.Address)
	if err != nil || host != "127.0.0.1" || peer.Node != "" || peer.Plan != "" {
		t.Fatal("unexpected custody scope")
	}
	return p, UpgradeEndpoint{Address: peer.Address, ServerName: "custodian.test", Roots: roots, Identity: id, Peer: sha256.Sum256(peer.Leaf)}
}

// Called only after TestInstalledStageTransport checks its isolated mounts.
func runTestPin(t *testing.T, publish bool) {
	t.Helper()
	path, err := os.Readlink("/proc/self/fd/4")
	groups, groupErr := os.Getgroups()
	if !testPinExec || len(os.Environ()) != 0 || groupErr != nil || len(groups) != 0 || err != nil ||
		filepath.Dir(path) != "/root" || !strings.HasPrefix(filepath.Base(path), "service-install-test-") {
		t.Fatal("custody outside the isolated fixture")
	}
	dir := os.NewFile(4, path)
	defer dir.Close()
	stamp, ok := ownerDirectoryStamp(dir)
	if !ok {
		t.Fatal("invalid custody store")
	}
	pipe := os.NewFile(5, "custody control")
	defer pipe.Close()
	until := time.Now().Add(time.Minute)
	ctx, cancel := context.WithDeadline(t.Context(), until)
	defer cancel()
	ch := testPinControl(t, pipe, until)
	id := testPinLeaf(t, x509.ExtKeyUsageServerAuth)
	tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	journalOK(t, err)
	defer tcp.Close()
	hello := testPinHello{Address: tcp.Addr().String(), Leaf: id.Certificate[0]}
	peer, roots := hello.exchange(t, ch)
	if !upgradeID.MatchString(peer.Node) || !validHash(peer.Plan) || peer.Address != "" {
		t.Fatal("invalid custody scope")
	}
	listener := UpgradeListener{Listener: tcp, Identity: id, Roots: roots, Peer: sha256.Sum256(peer.Leaf)}
	switch testPinSignal(ch) {
	case 'q':
		if after, ok := ownerDirectoryStamp(dir); !ok || after != stamp {
			t.Fatal("canceled retention changed the store")
		}
		return
	case 's':
	default:
		t.Fatal("missing custody decision")
	}
	// The recovery client attempts publication against the empty store.
	// Require a successful mutual handshake before counting the refusal.
	if !publish {
		conn, err := listener.accept(ctx, upgradegrant.CustodyALPN)
		journalOK(t, err)
		stream, err := upgradegrant.OpenCustodyStream(ctx, conn, listener.Peer)
		journalOK(t, err)
		if ServeIntentPin(ctx, stream, dir, peer.Node, peer.Plan, false) != ErrRecoveryRequired {
			t.Fatal("recovery client could publish")
		}
		if after, ok := ownerDirectoryStamp(dir); !ok || after != stamp || !testPinSend(ch, []byte{'d'}) {
			t.Fatal("unconfirmed recovery refusal")
		}
	}
	// A publish followed by two reads. The other process handles five
	// double reads and one rejected owner comparison (a single read).
	count := 11
	if publish {
		count = 3
	}
	for i := range count {
		journalOK(t, listener.ServeIntentPin(ctx, dir, peer.Node, peer.Plan, publish && i == 0))
	}
}
