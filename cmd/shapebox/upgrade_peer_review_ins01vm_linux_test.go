//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"os/exec"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"github.com/shapehost/shapebox/internal/userclient"
	"golang.org/x/sys/unix"
)

const (
	ins01ForwardManifest = "edc4468d91b6d100e1db96a90ddca95bede6a7f9e2d00f89b38cc9077e3c0092"
	ins01ForwardAgent    = "1b726f8e7cb01f400ca61eaedb0ec66f90d940317d3f4bbb1e58bfc38ecf0ce9"
	ins01ReviewRoot      = ins01Private + "/review"
)

type ins01ForwardScope struct {
	Node, Plan, SourceGeneration string
	Certificate                  [32]byte
}

func (s ins01ForwardScope) valid() bool {
	return ins01Actor.MatchString(s.Node) && s.Node != "00000000000000000000000000000000" &&
		ins01ExpectedPin(s.Plan) && ins01ExpectedPin(s.SourceGeneration) && s.Certificate != ([32]byte{})
}

// Both guests construct the same canonical public review from the authenticated
// child and operator roles. Only the installed supervisor observes registration.
// No private key, cookie or approval comes from this document.
func (s ins01ForwardScope) review(bundle serviceinstall.INS01ChildChannels, r upgradegrant.CoordinationRegistration) ([]byte, error) {
	if !s.valid() || !r.Valid() || r.Forward == nil {
		return nil, errINS01Peer
	}
	p := *r.Forward
	if p.Node != s.Node || p.Certificate != s.Certificate || p.Pending.Plan != s.Plan ||
		p.SourceGeneration != s.SourceGeneration || p.TargetHelper != ins01ForwardAgent ||
		p.TargetManifest != ins01ForwardManifest || !ins01ExpectedPin(p.Pending.Authorization) ||
		!ins01ExpectedPin(p.Generation) || p.Generation == p.SourceGeneration || p.Intent.After(time.Now()) ||
		!time.Now().Before(p.Expires) {
		return nil, errINS01Peer
	}
	peers, err := ins01CheckPeers(bundle, ins01EligibleReview)
	if err != nil {
		return nil, errINS01Peer
	}
	cert := func(der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	role := ins01Installer
	pin := peers[0].pins[role]
	return json.Marshal(userclient.UpgradeReview{Version: 1, Origin: ins01Origin, Registration: r,
		Installer: userclient.UpgradePeerReview{Address: role.address(), ServerName: role.name(), CA: cert(bundle.Installed.Root),
			Certificate: cert(bundle.Operator.Leaves[role]), PeerSHA256: hex.EncodeToString(pin[:])}})
}

// The operator writes only its own ephemeral key under the preflighted
// no-exec tmpfs. O_EXCL excludes replacement and any retry.
func ins01ReviewFile(dir *os.File, name string, data []byte) error {
	if dir == nil || name != "installer.key" && name != "review.json" || len(data) == 0 || len(data) > ins01WireLimit {
		return errINS01Peer
	}
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return errINS01Peer
	}
	f := os.NewFile(uintptr(fd), name)
	n, err := f.Write(data)
	if f.Close() != nil || err != nil || n != len(data) {
		return errINS01Peer
	}
	return nil
}

func (l *ins01Link) materializeReview(bundle serviceinstall.INS01ChildChannels, raw []byte) error {
	if l == nil || l.local == nil || l.local.public.Side != ins01Operator || !l.issued.Load() || len(raw) == 0 {
		return errINS01Peer
	}
	id := l.local.ids[ins01Installer]
	key, ok := id.PrivateKey.(ed25519.PrivateKey)
	if !ok || len(key) != ed25519.PrivateKeySize || len(id.Certificate) != 1 || !bytes.Equal(id.Certificate[0], bundle.Operator.Leaves[ins01Installer]) {
		return errINS01Peer
	}
	if os.Geteuid() != 0 || os.Getenv("SB_INS01_ACTION") != "peer-coordinate-v1" {
		return errINS01Peer
	}
	fd, err := unix.Open(ins01ReviewRoot, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return errINS01Peer
	}
	dir := os.NewFile(uintptr(fd), ins01ReviewRoot)
	defer dir.Close()
	var st unix.Statfs_t
	var info, base unix.Stat_t
	entries, err := dir.ReadDir(-1)
	if err != nil || len(entries) != 0 || unix.Fstat(fd, &info) != nil || unix.Lstat(ins01Private, &base) != nil || info.Dev != base.Dev || info.Mode != unix.S_IFDIR|0700 || info.Uid != 0 || info.Gid != 0 ||
		unix.Fstatfs(fd, &st) != nil || uint32(st.Type) != unix.TMPFS_MAGIC || st.Flags&unix.MS_NOEXEC == 0 {
		return errINS01Peer
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return errINS01Peer
	}
	defer clear(der)
	enc := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	defer clear(enc)
	if ins01ReviewFile(dir, "installer.key", enc) != nil || ins01ReviewFile(dir, "review.json", raw) != nil || unix.Lstat(ins01ReviewRoot, &base) != nil || info.Dev != base.Dev || info.Ino != base.Ino {
		return errINS01Peer
	}
	return nil
}

func ins01CoordinateCLI(ctx context.Context, digest string) error {
	const cli = "/root/operator/shapebox"
	if ctx == nil || ctx.Err() != nil || os.Getenv("SB_INS01_ACTION") != "peer-coordinate-v1" || !ins01ExpectedPin(digest) || digest == ins01EligibleReview ||
		!ins01VerifiedProgram(cli, ins01EligibleCLI, 0500, false) {
		return errINS01Peer
	}
	cfg := ins01Profile()
	cmd := exec.CommandContext(ctx, cli, "user", "upgrade-coordinate", "--origin", cfg.Origin,
		"--ca-file", cfg.CAFile, "--state-dir", cfg.StateDirectory, "--review-dir", ins01ReviewRoot, "--review-sha256", digest)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=/root/operator", "LC_ALL=C"}
	cmd.Dir = ins01Private
	cmd.SysProcAttr = &unix.SysProcAttr{Pdeathsig: unix.SIGKILL}
	raw, err := cmd.Output()
	defer clear(raw)
	if err != nil || ctx.Err() != nil || string(raw) != "{\"upgrade_coordination\":\"completed\"}\n" {
		return errINS01Peer
	}
	return nil
}
