//go:build integration

package nodeteardown

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/teardownproof"
	"golang.org/x/sys/unix"
)

// Stage only the fixture's synthetic qualification progress. The caller
// holds DATA and restores the original enrolled inode before unlocking.
func stageJointQualified(t *testing.T, identity string, c teardownproof.QualifiedClient, a hostruntime.QualificationProvenanceAcceptance, receipt hostruntime.Receipt) func() {
	t.Helper()
	data := filepath.Dir(filepath.Dir(identity))
	guardedComposedPaths(t, data)
	if identity != data+"/service-agent/identity.json" || !c.Valid() || c.Sequence != 1 || !a.Valid() ||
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
	raw, err := os.ReadFile(identity)
	must(err)

	var state jointClientState
	defer func() { clear(state.KeyPEM) }()
	must(json.Unmarshal(raw, &state))
	pin, ok := jointIdentityPin(raw, ca, c.NodeID, state.ServerURL, state.ServerCAHash)
	if !ok || pin.Certificate != c.Certificate || pin.CSR != c.CSR {
		t.Fatal("unexpected initial joint identity")
	}

	// Match the field order of nodeclient.state and qualificationProgress.
	state.Sequence = c.Sequence
	qualified := struct {
		Qualification struct {
			ProvenanceSHA256 string                            `json:"provenance_sha256"`
			Key              string                            `json:"key"`
			Generation       string                            `json:"generation"`
			Challenge        enrollment.QualificationChallenge `json:"challenge"`
			Started          bool                              `json:"started"`
			Receipt          hostruntime.Receipt               `json:"receipt"`
			Accepted         enrollment.QualificationResult    `json:"accepted"`
		} `json:"qualification"`
		jointClientState
	}{jointClientState: state}
	p := &qualified.Qualification
	p.ProvenanceSHA256, p.Key, p.Generation = a.ProvenanceSHA256, strings.Repeat("3", 32), c.GenerationSHA256
	p.Challenge = enrollment.QualificationChallenge{
		ID: c.ChallengeID, NodeID: c.NodeID, Epoch: c.Epoch, GenerationSHA256: c.GenerationSHA256,
		IssuedAt: time.UnixMicro(c.IssuedMicros).UTC(), ExpiresAt: time.UnixMicro(c.ExpiresMicros).UTC(),
	}
	p.Started, p.Receipt = true, receipt
	p.Accepted = enrollment.QualificationResult{
		ChallengeID: a.ChallengeID, Epoch: a.Epoch, GenerationSHA256: a.GenerationSHA256, ReceiptSHA256: a.ReceiptSHA256,
		AcceptedAt: a.AcceptedAt.UTC(), ValidUntil: a.ValidUntil.UTC(), Scope: "linux_smoke_only",
	}
	body := dvJSON(t, qualified)
	defer clear(body)
	if got, ok := nodeclient.ReviewQualifiedIdentity(body, ca, c.NodeID, state.ServerURL, state.ServerCAHash, a.ProvenanceSHA256); !ok || got != c {
		t.Fatal("synthetic joint identity differs from SQL")
	}

	// Keep the inode in the reviewed plan. This simulates the saved
	// contents only, not the agent's atomic persistence protocol.
	fd, err := unix.Open(identity, unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	must(err)
	file := os.NewFile(uintptr(fd), identity)
	var st unix.Stat_t
	must(unix.Fstat(fd, &st))
	if st.Mode != unix.S_IFREG|0600 || st.Nlink != 1 || st.Uid != serviceinstall.UID || st.Gid != serviceinstall.GID {
		file.Close()
		t.Fatal("unexpected disposable identity")
	}
	replace := func(b []byte) error {
		if _, err := file.WriteAt(b, 0); err != nil {
			return err
		}
		return file.Truncate(int64(len(b)))
	}
	restore := func() {
		defer clear(raw)
		defer file.Close()
		must(replace(raw))
	}
	if err := replace(body); err != nil {
		restore()
		t.Fatal(err)
	}
	return restore
}
