//go:build linux || darwin

package userclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// UpgradeReview is the exact public document pinned by the operator.
// The signer for each role stays in a separate private file on that host.
type UpgradeReview struct {
	Version             int                                   `json:"version"`
	Origin              string                                `json:"origin"`
	Registration        upgradegrant.CoordinationRegistration `json:"registration"`
	Installer           UpgradePeerReview                     `json:"installer"`
	Observer            *UpgradePeerReview                    `json:"observer,omitempty"`
	Custodian           *UpgradePeerReview                    `json:"custodian,omitempty"`
	Confirmation        *UpgradePeerReview                    `json:"confirmation,omitempty"`
	ConfirmationCustody *UpgradePeerReview                    `json:"confirmation_custody,omitempty"`
}

type UpgradePeerReview struct {
	Address     string `json:"address"`
	ServerName  string `json:"server_name"`
	CA          string `json:"ca"`
	Certificate string `json:"certificate"`
	PeerSHA256  string `json:"peer_sha256"`
}

func upgradeDirectory(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, errCoordinator
	}
	flags := unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := unix.Open("/", flags, 0)
	if err != nil {
		return nil, errCoordinator
	}
	for part := range strings.SplitSeq(path[1:], "/") {
		next, e := unix.Openat(fd, part, flags, 0)
		unix.Close(fd)
		if e != nil {
			return nil, errCoordinator
		}
		fd = next
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != uint32(os.Geteuid()) || uint32(st.Mode) != unix.S_IFDIR|0700 {
		unix.Close(fd)
		return nil, errCoordinator
	}
	return os.NewFile(uintptr(fd), path), nil
}

// Require a single directory entry. Check it before opening, then compare
// the descriptor to the named entry again after the bounded read.
func upgradeReviewFile(dir *os.File, name string, limit int64) ([]byte, error) {
	if name == "" || name == "." || name == ".." || strings.Contains(name, "/") {
		return nil, errCoordinator
	}
	var listed, opened, end unix.Stat_t
	if unix.Fstatat(int(dir.Fd()), name, &listed, unix.AT_SYMLINK_NOFOLLOW) != nil || uint32(listed.Mode) != unix.S_IFREG|0600 || listed.Nlink != 1 || listed.Uid != uint32(os.Geteuid()) || listed.Size <= 0 || listed.Size > limit {
		return nil, errCoordinator
	}
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errCoordinator
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	matches := func(s unix.Stat_t) bool {
		return s.Dev == listed.Dev && s.Ino == listed.Ino && s.Mode == listed.Mode && s.Size == listed.Size && s.Ctim == listed.Ctim && s.Uid == listed.Uid && s.Nlink == 1
	}
	if unix.Fstat(fd, &opened) != nil || !matches(opened) {
		return nil, errCoordinator
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) != listed.Size || unix.Fstatat(int(dir.Fd()), name, &end, unix.AT_SYMLINK_NOFOLLOW) != nil || !matches(end) {
		clear(b)
		return nil, errCoordinator
	}
	return b, nil
}

func singleUpgradePEM(raw []byte, kind string) []byte {
	b, rest := pem.Decode(raw)
	if b == nil || b.Type != kind || len(b.Headers) != 0 || len(rest) != 0 || !bytes.Equal(raw, pem.EncodeToMemory(b)) {
		return nil
	}
	return b.Bytes
}

func (p UpgradePeerReview) endpoint(dir *os.File, role string) (UpgradeEndpoint, error) {
	var zero UpgradeEndpoint
	pin, err := hex.DecodeString(p.PeerSHA256)
	if err != nil || len(pin) != 32 || hex.EncodeToString(pin) != p.PeerSHA256 {
		return zero, errCoordinator
	}
	ca, err := x509.ParseCertificate(singleUpgradePEM([]byte(p.CA), "CERTIFICATE"))
	now := time.Now()
	if err != nil || !ca.IsCA || !ca.BasicConstraintsValid || now.Before(ca.NotBefore) || !now.Before(ca.NotAfter) {
		return zero, errCoordinator
	}
	cert := singleUpgradePEM([]byte(p.Certificate), "CERTIFICATE")
	leaf, err := x509.ParseCertificate(cert)
	if err != nil || leaf.IsCA {
		return zero, errCoordinator
	}
	key, err := upgradeReviewFile(dir, role+".key", 64<<10)
	if err != nil {
		return zero, errCoordinator
	}
	defer clear(key)
	der := singleUpgradePEM(key, "PRIVATE KEY")
	if len(der) == 0 {
		return zero, errCoordinator
	}
	id, err := tls.X509KeyPair([]byte(p.Certificate), key)
	clear(der)
	if err != nil {
		return zero, errCoordinator
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return UpgradeEndpoint{Address: p.Address, ServerName: p.ServerName, Roots: roots, Identity: id, Peer: [32]byte(pin)}, nil
}

// Only the independently pinned v2 review may select a local bind.
// Avoid name resolution, ephemeral ports and wildcard or scoped addresses.
func (r UpgradeReview) confirmationListener(dir *os.File, cfg *UpgradeOperatorConfig) error {
	addr, err := netip.ParseAddrPort(r.Confirmation.Address)
	ip := addr.Addr()
	if err != nil || addr.String() != r.Confirmation.Address || addr.Port() == 0 || ip.Zone() != "" || ip.Is4In6() || (!ip.IsLoopback() && !ip.IsGlobalUnicast()) || r.Confirmation.ServerName != "" {
		return errCoordinator
	}
	server, err := r.Confirmation.endpoint(dir, "confirmation")
	if err != nil {
		return errCoordinator
	}
	read, err := r.ConfirmationCustody.endpoint(dir, "confirmation-custody")
	if err != nil {
		return errCoordinator
	}
	pins := map[[32]byte]bool{r.Registration.Rollback.Certificate: true}
	for _, e := range []*UpgradeEndpoint{&cfg.Installer, &cfg.Observer, &cfg.Custodian, &read} {
		if e.Address == server.Address || e.Prepare(pins) != nil {
			return errCoordinator
		}
	}
	socket, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(addr))
	if err != nil {
		return errCoordinator
	}
	listener := serviceinstall.UpgradeListener{Listener: socket, Peer: server.Peer, Roots: server.Roots, Identity: server.Identity}
	prepared, err := listener.PrepareConfirmation(pins)
	if err != nil {
		socket.Close()
		return errCoordinator
	}
	cfg.Confirmation, cfg.ConfirmationCustody = &prepared, read
	return nil
}

func loadUpgradeReview(dir *os.File, origin, pin string) (UpgradeReview, UpgradeOperatorConfig, error) {
	var zero UpgradeReview
	var none UpgradeOperatorConfig
	raw, err := upgradeReviewFile(dir, "review.json", 256<<10)
	digest := sha256.Sum256(raw)
	if err != nil || hex.EncodeToString(digest[:]) != pin {
		return zero, none, errCoordinator
	}
	var review UpgradeReview
	if json.Unmarshal(raw, &review) != nil || (review.Version != 1 && review.Version != 2) || review.Origin != origin || !review.Registration.Valid() {
		return zero, none, errCoordinator
	}
	canonical, err := json.Marshal(review)
	rollback := review.Registration.Rollback != nil
	integrated := review.Version == 2
	if integrated && !rollback || (review.Confirmation != nil) != integrated || (review.ConfirmationCustody != nil) != integrated {
		return zero, none, errCoordinator
	}
	if err != nil || !bytes.Equal(raw, canonical) || (review.Observer != nil) != rollback || (review.Custodian != nil) != rollback {
		return zero, none, errCoordinator
	}
	var cfg UpgradeOperatorConfig
	cfg.Installer, err = review.Installer.endpoint(dir, "installer")
	if err != nil {
		return zero, none, errCoordinator
	}
	if rollback {
		cfg.Observer, err = review.Observer.endpoint(dir, "observer")
		if err != nil {
			return zero, none, errCoordinator
		}
		cfg.Custodian, err = review.Custodian.endpoint(dir, "custodian")
		if err != nil {
			return zero, none, errCoordinator
		}
		fd, err := unix.Openat(int(dir.Fd()), "archive", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return zero, none, errCoordinator
		}
		cfg.Archive = os.NewFile(uintptr(fd), filepath.Join(dir.Name(), "archive"))
	}
	if integrated && review.confirmationListener(dir, &cfg) != nil {
		cfg.Archive.Close()
		return zero, none, errCoordinator
	}
	return review, cfg, nil
}

// RunReviewedUpgrade accepts no credentials or paths from the installer.
// The operator must supply the digest from an independent review.
func (c *Client) RunReviewedUpgrade(ctx context.Context, directory, pin string) error {
	if c == nil || ctx == nil || ctx.Err() != nil || c.cfg.DevLoopback || !strings.HasPrefix(c.cfg.Origin, "https://") || c.authenticated() != nil {
		return errCoordinator
	}
	dir, err := upgradeDirectory(directory)
	if err != nil {
		return errCoordinator
	}
	defer dir.Close()
	review, cfg, err := loadUpgradeReview(dir, c.cfg.Origin, pin)
	if err != nil {
		return errCoordinator
	}
	if cfg.Archive != nil {
		defer cfg.Archive.Close()
	}
	if cfg.Confirmation != nil {
		defer cfg.Confirmation.Listener.Close()
	}
	return c.RunUpgradeOperator(ctx, review.Registration, cfg)
}
