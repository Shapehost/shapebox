//go:build linux && integration && ins01vm && ins01cycle && ins01writer

package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"os"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// Disposable guest only. Independent TLS identities exercise the actual pin
// protocol. Both roles run in this process under the same test supervisor.
type ins01Pin struct {
	channels          writerJournalChannels
	publisher, reader UpgradeListener
	writeDir, readDir *os.File
	node, plan        string
	stamp             upgradeJournalStamp
	entry             retirementStamp
	ctx               context.Context
	cancel            context.CancelFunc
	done              chan struct{}
	complete          bool
	listenErr         error
	closed            atomic.Bool
}

func openINS01Pin(ctx context.Context, node, plan string) (*ins01Pin, error) {
	const remote = "/root/ins01vm/intent-custodian"
	const local = "/root/ins01vm/intent-review"
	if os.Geteuid() != 0 || rootPath(remote, true) != nil || rootPath(local, true) != nil {
		return nil, ErrRecoveryRequired
	}
	open := func(name string) (*os.File, error) {
		fd, err := unix.Openat2(unix.AT_FDCWD, name, &unix.OpenHow{
			Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS,
		})
		if err != nil {
			return nil, ErrRecoveryRequired
		}
		return os.NewFile(uintptr(fd), name), nil
	}
	dir, err := open(remote)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	defer dir.Close()
	archive, err := open(local)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	defer archive.Close()
	return startINS01Pin(ctx, node, plan, dir, archive)
}

// Borrow both protected roots, reopening the custodian independently for
// each role. No peer can select a path or supply the node or plan.
func startINS01Pin(ctx context.Context, node, plan string, dir, archive *os.File) (*ins01Pin, error) {
	if ctx == nil || upgradeReviewExpired(ctx) || os.Geteuid() != 0 || !upgradeID.MatchString(node) || len(plan) != 64 || !validHash(plan) {
		return nil, ErrRecoveryRequired
	}
	_, bounded := ctx.Deadline()
	stamp, ok := ownerDirectoryStamp(dir)
	local, other := ownerDirectoryStamp(archive)
	var fs unix.Statfs_t
	if !bounded || !ok || !other || stamp.Dev == local.Dev && stamp.Ino == local.Ino ||
		unix.Fstatfs(int(dir.Fd()), &fs) != nil || uint32(fs.Type) == unix.TMPFS_MAGIC || uint32(fs.Type) == unix.RAMFS_MAGIC {
		return nil, ErrRecoveryRequired
	}
	p := &ins01Pin{node: node, plan: plan, stamp: stamp, done: make(chan struct{})}
	ready := false
	defer func() {
		if !ready {
			p.release()
		}
	}()
	for _, dst := range []**os.File{&p.writeDir, &p.readDir} {
		fd, err := openOwnerFile(dir, ".", unix.O_RDONLY|unix.O_DIRECTORY)
		if err != nil {
			return nil, ErrRecoveryRequired
		}
		*dst = os.NewFile(uintptr(fd), dir.Name())
	}
	if names, err := p.writeDir.Readdirnames(1); err != io.EOF || len(names) != 0 || !p.intact() {
		return nil, ErrRecoveryRequired
	}
	reserved := make(map[[32]byte]bool)
	if !ins01PinPair(&p.channels.publisher, &p.publisher, reserved) ||
		!ins01PinPair(&p.channels.recovery, &p.reader, reserved) ||
		len(reserved) != 4 || !p.intact() || upgradeReviewExpired(ctx) {
		return nil, ErrRecoveryRequired
	}
	p.ctx, p.cancel = context.WithTimeout(ctx, 2*time.Minute)
	ready = true
	go func() {
		defer close(p.done)
		p.complete = p.serve()
		p.listenErr = p.closeListeners()
	}()
	return p, nil
}

func ins01PinLeaf(role x509.ExtKeyUsage) (tls.Certificate, error) {
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, ErrRecoveryRequired
	}
	now := time.Now()
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"custodian.test"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(5 * time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{role},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, public, key)
	if err == nil {
		id, check := upgradegrant.EndpointIdentity(tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, role)
		if check == nil {
			return id, nil
		}
	}
	clear(key)
	return tls.Certificate{}, ErrRecoveryRequired
}

func ins01PinPair(client *UpgradeEndpoint, server *UpgradeListener, pins map[[32]byte]bool) bool {
	var err error
	client.Identity, err = ins01PinLeaf(x509.ExtKeyUsageClientAuth)
	if err != nil {
		return false
	}
	server.Identity, err = ins01PinLeaf(x509.ExtKeyUsageServerAuth)
	if err != nil {
		return false
	}
	server.Listener, err = net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return false
	}
	client.Address, client.ServerName = server.Listener.Addr().String(), "custodian.test"
	client.Roots, server.Roots = x509.NewCertPool(), x509.NewCertPool()
	client.Roots.AddCert(server.Identity.Leaf)
	server.Roots.AddCert(client.Identity.Leaf)
	client.Peer, server.Peer = sha256.Sum256(server.Identity.Leaf.Raw), sha256.Sum256(client.Identity.Leaf.Raw)
	return client.Prepare(pins) == nil
}

func (p *ins01Pin) intact() bool {
	for _, dir := range []*os.File{p.writeDir, p.readDir} {
		if stamp, ok := ownerDirectoryStamp(dir); !ok || stamp != p.stamp {
			return false
		}
	}
	if p.entry == (retirementStamp{}) {
		return true
	}
	entry, err := privateEntryNamed(p.readDir, p.plan+".intent.pin", false, operatorPinLimit)
	return err == nil && entry == p.entry
}

// Both roles use a new authenticated stream for each operation. Serialize
// the two listeners so publication cannot precede the negative control.
func (p *ins01Pin) serve() bool {
	exchange := func(l UpgradeListener, dir *os.File, publish, negative bool) bool {
		conn, err := l.accept(p.ctx, upgradegrant.CustodyALPN)
		if err != nil {
			return false
		}
		stream, err := upgradegrant.OpenCustodyStream(p.ctx, conn, l.Peer)
		if err != nil {
			return false
		}
		if !p.intact() {
			stream.Close()
			return false
		}
		err = ServeIntentPin(p.ctx, stream, dir, p.node, p.plan, publish)
		if upgradeReviewExpired(p.ctx) || negative && err != ErrRecoveryRequired || !negative && err != nil {
			return false
		}
		if publish {
			stamp, ok := ownerDirectoryStamp(p.writeDir)
			names, list := p.readDir.Readdirnames(2)
			if !ok || stamp.Dev != p.stamp.Dev || stamp.Ino != p.stamp.Ino ||
				list != nil || len(names) != 1 || names[0] != p.plan+".intent.pin" {
				return false
			}
			p.stamp = stamp
			p.entry, err = privateEntryNamed(p.writeDir, names[0], false, operatorPinLimit)
			if err != nil {
				return false
			}
		}
		return p.intact()
	}
	if !exchange(p.reader, p.readDir, false, true) || !exchange(p.publisher, p.writeDir, true, false) {
		return false
	}
	// retainOwnedIntent confirms the archive on either side of one read.
	for range 2 {
		if !exchange(p.publisher, p.writeDir, false, false) {
			return false
		}
	}
	// One initial load, occupied.review's reservation and confirmation,
	// and a final load. Each load makes two fresh challenges.
	for range 8 {
		if !exchange(p.reader, p.readDir, false, false) {
			return false
		}
	}
	return true
}

func (p *ins01Pin) closeListeners() error {
	var err error
	for _, l := range []*UpgradeListener{&p.publisher, &p.reader} {
		if l.Listener != nil && l.Listener.Close() != nil {
			err = ErrRecoveryRequired
		}
		l.Listener = nil
	}
	return err
}

func (p *ins01Pin) release() error {
	err := p.closeListeners()
	for _, dir := range []*os.File{p.writeDir, p.readDir} {
		if dir != nil && dir.Close() != nil {
			err = ErrRecoveryRequired
		}
	}
	for _, id := range []tls.Certificate{p.channels.publisher.Identity, p.channels.recovery.Identity, p.publisher.Identity, p.reader.Identity} {
		if key, ok := id.PrivateKey.(ed25519.PrivateKey); ok {
			clear(key)
		}
	}
	return err
}

// The last client can return just before the server finishes checking the
// pin. Allow bounded completion, then interrupt accept, handshake or stream
// I/O and join the server before clearing either signer's backing bytes.
func (p *ins01Pin) close(success bool) error {
	if p == nil || p.cancel == nil || p.done == nil || !p.closed.CompareAndSwap(false, true) {
		return ErrRecoveryRequired
	}
	confirmed := false
	if success {
		select {
		case <-p.done:
			confirmed = p.complete && p.intact() && !upgradeReviewExpired(p.ctx)
		case <-p.ctx.Done():
		case <-time.After(time.Second):
		}
	}
	p.cancel()
	<-p.done
	if p.release() != nil || p.listenErr != nil || success && !confirmed {
		return ErrRecoveryRequired
	}
	return nil
}
