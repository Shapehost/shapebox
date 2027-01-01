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

const ins01ReviewRoot = ins01Private + "/review"

func ins01AllowedAction(action string) bool {
	return serviceinstall.INS01EligiblePair && (action == ins01LaunchAction ||
		!serviceinstall.INS01RollbackPair && action == "peer-login-v1")
}

type ins01PeerScope struct {
	Node, Plan, SourceGeneration string
	Certificate                  [32]byte
	Completion                   string `json:",omitempty"`
}

func (s ins01PeerScope) valid() bool {
	return (serviceinstall.INS01RollbackPair && ins01ExpectedPin(s.Completion) ||
		!serviceinstall.INS01RollbackPair && s.Completion == "") &&
		ins01Actor.MatchString(s.Node) && s.Node != "00000000000000000000000000000000" &&
		ins01ExpectedPin(s.Plan) && ins01ExpectedPin(s.SourceGeneration) && s.Certificate != ([32]byte{})
}

// Both guests construct the same canonical public review from the authenticated
// child and operator roles. Only the installed supervisor observes registration.
// No private key, cookie or approval comes from this document.
func (s ins01PeerScope) review(bundle serviceinstall.INS01ChildChannels, r upgradegrant.CoordinationRegistration) ([]byte, error) {
	if !s.valid() || !r.Valid() || !s.matches(r, time.Now()) {
		return nil, errINS01Peer
	}
	peers, err := ins01CheckPeers(bundle, ins01EligibleReview)
	if err != nil {
		return nil, errINS01Peer
	}
	cert := func(der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	peer := func(role ins01Role) *userclient.UpgradePeerReview {
		pin := peers[0].pins[role]
		name := role.name()
		if role == ins01Confirmation {
			// This is the operator listener, never a remote dial target.
			name = ""
		}
		return &userclient.UpgradePeerReview{Address: role.address(), ServerName: name, CA: cert(bundle.Installed.Root),
			Certificate: cert(bundle.Operator.Leaves[role]), PeerSHA256: hex.EncodeToString(pin[:])}
	}
	doc := userclient.UpgradeReview{Version: 1, Origin: ins01Origin, Registration: r, Installer: *peer(ins01Installer)}
	if serviceinstall.INS01RollbackPair {
		doc.Version = 2
		doc.Observer, doc.Custodian = peer(ins01Observer), peer(ins01Custodian)
		doc.Confirmation, doc.ConfirmationCustody = peer(ins01Confirmation), peer(ins01ReadOnly)
	}
	return json.Marshal(doc)
}

type ins01ReviewKey struct {
	role ins01Role
	name string
}

func ins01ReviewKeys() []ins01ReviewKey {
	keys := []ins01ReviewKey{{ins01Installer, "installer.key"}}
	if serviceinstall.INS01RollbackPair {
		keys = append(keys, ins01ReviewKey{ins01Observer, "observer.key"}, ins01ReviewKey{ins01Custodian, "custodian.key"},
			ins01ReviewKey{ins01Confirmation, "confirmation.key"}, ins01ReviewKey{ins01ReadOnly, "confirmation-custody.key"})
	}
	return keys
}

// The operator writes only its own ephemeral keys under the preflighted
// no-exec tmpfs. O_EXCL excludes replacement and any retry.
func ins01ReviewFile(dir *os.File, name string, data []byte) error {
	allowed := name == "review.json"
	for _, role := range ins01ReviewKeys() {
		allowed = allowed || name == role.name
	}
	if dir == nil || !allowed || len(data) == 0 || len(data) > ins01WireLimit {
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
	if os.Geteuid() != 0 || os.Getenv("SB_INS01_ACTION") != ins01LaunchAction {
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
	for _, role := range ins01ReviewKeys() {
		if l.writeReviewKey(dir, role, bundle) != nil {
			return errINS01Peer
		}
	}
	if ins01ReviewFile(dir, "review.json", raw) != nil || unix.Lstat(ins01ReviewRoot, &base) != nil || info.Dev != base.Dev || info.Ino != base.Ino {
		return errINS01Peer
	}
	return nil
}

func (l *ins01Link) writeReviewKey(dir *os.File, role ins01ReviewKey, bundle serviceinstall.INS01ChildChannels) error {
	allowed := false
	for _, key := range ins01ReviewKeys() {
		allowed = allowed || role == key
	}
	if !allowed || l == nil || l.local == nil || l.local.public.Side != ins01Operator {
		return errINS01Peer
	}
	id := l.local.ids[role.role]
	key, ok := id.PrivateKey.(ed25519.PrivateKey)
	if !ok || len(key) != ed25519.PrivateKeySize || len(id.Certificate) != 1 || !bytes.Equal(id.Certificate[0], bundle.Operator.Leaves[role.role]) {
		return errINS01Peer
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return errINS01Peer
	}
	defer clear(der)
	enc := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	defer clear(enc)
	return ins01ReviewFile(dir, role.name, enc)
}

func ins01CoordinateCLI(ctx context.Context, digest string) error {
	const cli = "/root/operator/shapebox"
	if ctx == nil || ctx.Err() != nil || os.Getenv("SB_INS01_ACTION") != ins01LaunchAction || !ins01ExpectedPin(digest) || digest == ins01EligibleReview ||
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
