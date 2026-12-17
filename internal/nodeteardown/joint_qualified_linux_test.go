//go:build integration

package nodeteardown

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/teardownproof"
	"golang.org/x/sys/unix"
)

// Stage the exact identity saved by the disposable qualified client. The caller
// holds DATA and restores the original enrolled inode before unlocking.
func stageJointQualified(t *testing.T, identity string, c teardownproof.QualifiedClient, a hostruntime.QualificationProvenanceAcceptance) func() {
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
	// Verify and overwrite the same disposable inode. The real client
	// performed its atomic persistence separately in the private handoff.
	fd, err := unix.Open(identity, unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	must(err)
	file := os.NewFile(uintptr(fd), identity)
	var raw []byte
	staged := false
	defer func() {
		if !staged {
			clear(raw)
			file.Close()
		}
	}()
	var st unix.Stat_t
	must(unix.Fstat(fd, &st))
	if st.Mode != unix.S_IFREG|0600 || st.Nlink != 1 || st.Uid != serviceinstall.UID || st.Gid != serviceinstall.GID || st.Size <= 0 || st.Size > maxConfigFile {
		t.Fatal("unexpected disposable identity")
	}
	raw = make([]byte, st.Size)
	_, err = file.ReadAt(raw, 0)
	must(err)
	var state struct {
		ServerURL    string `json:"server_url"`
		ServerCAHash string `json:"server_ca_sha256"`
	}
	must(json.Unmarshal(raw, &state))
	pin, ok := jointIdentityPin(raw, ca, c.NodeID, state.ServerURL, state.ServerCAHash)
	if !ok || pin.Certificate != c.Certificate || pin.CSR != c.CSR {
		t.Fatal("unexpected initial joint identity")
	}

	dir := os.Getenv("SHAPEBOX_TEST_JOINT_DIR")
	jointInstallPath(t, dir)
	path := filepath.Join(dir, "qualified-state", "identity.json")
	var saved, after unix.Stat_t
	must(unix.Lstat(path, &saved))
	if saved.Mode != unix.S_IFREG|0600 || saved.Uid != 0 || saved.Gid != 0 || saved.Nlink != 1 {
		t.Fatal("expected a private qualified client identity")
	}
	body, err := ReadProtectedFile(path, maxConfigFile)
	defer clear(body)
	must(err)
	must(unix.Lstat(path, &after))
	if !sameInventoryFleet(saved, after) {
		t.Fatal("qualified client identity changed during read")
	}
	if got, ok := nodeclient.ReviewQualifiedIdentity(body, ca, c.NodeID, state.ServerURL, state.ServerCAHash, a.ProvenanceSHA256); !ok || got != c {
		t.Fatal("saved qualified client differs from SQL")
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
		must(replace(raw))
	}
}
