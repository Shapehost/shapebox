//go:build integration

package nodeteardown

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/teardownproof"
	"golang.org/x/sys/unix"
)

// A successful comparison requires the exact inode in the blocked plan.
// Only this disposable fixture overwrites it, while the caller holds DATA.
func stageJointQualified(t *testing.T, identity string, c teardownproof.QualifiedClient, a hostruntime.QualificationProvenanceAcceptance) func() {
	t.Helper()
	return prepareJointQualified(t, identity, c, a, false)
}

// This negative case keeps both installed directories intact and substitutes
// the actual saved identity inode after the blocked plan was built.
func exchangeJointQualified(t *testing.T, identity string, c teardownproof.QualifiedClient, a hostruntime.QualificationProvenanceAcceptance) func() {
	t.Helper()
	return prepareJointQualified(t, identity, c, a, true)
}

func prepareJointQualified(t *testing.T, identity string, c teardownproof.QualifiedClient, a hostruntime.QualificationProvenanceAcceptance, exchange bool) func() {
	t.Helper()
	data := filepath.Dir(filepath.Dir(identity))
	guardedComposedPaths(t, data)
	if identity != data+"/service-agent/identity.json" || !c.Valid() || c.Sequence != 2 || !a.Valid() ||
		a.NodeID != c.NodeID || a.ChallengeID != c.ChallengeID || a.Epoch != c.Epoch ||
		a.GenerationSHA256 != c.GenerationSHA256 || a.ReceiptSHA256 != c.ReceiptSHA256 ||
		!a.AcceptedAt.Equal(time.UnixMicro(c.AcceptedMicros)) || !a.ValidUntil.Equal(time.UnixMicro(c.ValidUntilMicros)) {
		t.Fatal("inconsistent joint qualification")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ca, err := ReadProtectedFile(serviceinstall.TeardownConfigRoot+"/node-ca.pem", maxConfigFile)
	must(err)
	initial := pinJointState(t, filepath.Dir(identity))
	staged := false
	defer func() {
		if !staged {
			initial.close()
		}
	}()
	raw := initial.read(t)
	defer func() {
		if !staged || exchange {
			clear(raw)
		}
	}()
	var state struct {
		ServerURL    string `json:"server_url"`
		ServerCAHash string `json:"server_ca_sha256"`
	}
	must(json.Unmarshal(raw, &state))
	pin, ok := jointIdentityPin(raw, ca, c.NodeID, state.ServerURL, state.ServerCAHash)
	if !ok || pin.Certificate != c.Certificate || pin.CSR != c.CSR {
		t.Fatal("unexpected initial joint identity")
	}

	dir := jointServiceState(t, data)
	var saved *jointStatePair
	var body []byte
	if exchange {
		saved = pinJointState(t, dir)
		defer func() {
			if !staged {
				saved.close()
			}
		}()
		body = saved.read(t)
	} else {
		body = jointSavedIdentity(t, dir)
	}
	defer clear(body)
	if got, ok := nodeclient.ReviewQualifiedIdentity(body, ca, c.NodeID, state.ServerURL, state.ServerCAHash, a.ProvenanceSHA256); !ok || got != c {
		t.Fatal("saved qualified client differs from SQL")
	}
	initial.verify(t)
	if exchange {
		swap := func(from, to *jointStatePair) {
			t.Helper()
			initial.named(t, from)
			saved.named(t, to)
			must(unix.Renameat2(initial.dir.fd, "identity.json", saved.dir.fd, "identity.json", unix.RENAME_EXCHANGE))
		}
		saved.verify(t)
		swap(initial, saved)
		restore := func() {
			swap(saved, initial)
			initial.named(t, initial)
			saved.named(t, saved)
		}
		defer func() {
			if !staged {
				restore()
			}
		}()
		initial.named(t, saved)
		saved.named(t, initial)
		staged = true
		return func() {
			defer initial.close()
			defer saved.close()
			restore()
		}
	}

	fd, err := unix.Openat(initial.dir.fd, "identity.json", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	must(err)
	file := os.NewFile(uintptr(fd), identity)
	defer func() {
		if !staged {
			file.Close()
		}
	}()
	var st unix.Stat_t
	must(unix.Fstat(fd, &st))
	if !sameInventoryFleet(st, initial.file.st) {
		t.Fatal("initial joint identity replaced")
	}
	replace := func(b []byte) error {
		if _, err := file.WriteAt(b, 0); err != nil {
			return err
		}
		return file.Truncate(int64(len(b)))
	}
	if err := replace(body); err != nil {
		must(replace(raw))
		t.Fatal(err)
	}
	staged = true
	return func() {
		defer clear(raw)
		defer file.Close()
		defer initial.close()
		must(replace(raw))
		initial.named(t, initial)
	}
}

// jointSavedIdentity reads service-owned state from the private mount as
// root. The caller must clear the returned bytes.
func jointSavedIdentity(t *testing.T, dir string) []byte {
	t.Helper()
	p := pinJointState(t, dir)
	defer p.close()
	return p.read(t)
}

type jointStatePair struct {
	dir, file *observed
	validator serviceIdentityFile
}

func pinJointState(t *testing.T, path string) *jointStatePair {
	t.Helper()
	fs, err := openFS("/", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer fs.close()
	mount, err := statxMountID(unix.AT_FDCWD, "/var/lib")
	if err != nil || mount == 0 {
		t.Fatal("missing joint state mount")
	}
	dir, err := fs.lookup(path)
	if err != nil {
		t.Fatal(err)
	}
	p := &jointStatePair{dir: dir}
	pinned := false
	defer func() {
		if !pinned {
			p.close()
		}
	}()
	if dir.st.Mode != unix.S_IFDIR|0700 || dir.st.Uid != serviceinstall.UID || dir.st.Gid != serviceinstall.GID {
		t.Fatal("unexpected service state directory")
	}
	local := fsys{root: dir.fd}
	p.file, err = local.lookup("/identity.json")
	if err != nil {
		t.Fatal(err)
	}
	p.validator.host = Host{DataDevice: uint64(dir.st.Dev), MountID: strconv.FormatUint(mount, 10)}
	p.verify(t)
	pinned = true
	return p
}

func (p *jointStatePair) close() {
	if p.file != nil {
		p.file.close()
	}
	p.dir.close()
}

// Rename changes the file ctime and the directory mtime. Check the
// original descriptors and the live names on both sides of each exchange.
func (p *jointStatePair) named(t *testing.T, want *jointStatePair) {
	t.Helper()
	var dir, file unix.Stat_t
	if unix.Fstatat(p.dir.parent, p.dir.name, &dir, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		dir.Dev != p.dir.st.Dev || dir.Ino != p.dir.st.Ino || dir.Mode != p.dir.st.Mode ||
		dir.Uid != serviceinstall.UID || dir.Gid != serviceinstall.GID ||
		unix.Fstatat(p.dir.fd, "identity.json", &file, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		file.Dev != want.file.st.Dev || file.Ino != want.file.st.Ino || file.Mode != want.file.st.Mode ||
		file.Uid != serviceinstall.UID || file.Gid != serviceinstall.GID || file.Nlink != 1 || file.Size != want.file.st.Size {
		t.Fatal("joint service state changed")
	}
}

func (p *jointStatePair) verify(t *testing.T) {
	t.Helper()
	p.named(t, p)
	if !p.validator.valid(p.file) {
		t.Fatal("invalid joint identity")
	}
}

func (p *jointStatePair) read(t *testing.T) []byte {
	t.Helper()
	p.verify(t)
	body := make([]byte, p.file.st.Size+1)
	n, err := unix.Pread(p.file.fd, body, 0)
	if err != nil || int64(n) != p.file.st.Size {
		clear(body)
		t.Fatal("cannot read pinned joint identity")
	}
	p.verify(t)
	return body[:n]
}
