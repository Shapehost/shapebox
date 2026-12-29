//go:build integration && (linux || darwin)

package machines_test

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"github.com/shapehost/shapebox/internal/userclient"
)

type upgradeReviewRoots struct {
	installer, observer, custodian    []byte
	confirmation, confirmationCustody []byte
}

// Supply the independently reviewed pins through the same files the
// operator uses. Only ephemeral test identities enter this directory.
func writeUpgradeReview(t *testing.T, origin string, registration upgradegrant.CoordinationRegistration, cfg userclient.UpgradeOperatorConfig, roots upgradeReviewRoots) (string, string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	peer := func(role string, e userclient.UpgradeEndpoint, root []byte) *userclient.UpgradePeerReview {
		t.Helper()
		key, err := x509.MarshalPKCS8PrivateKey(e.Identity.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		write(role+".key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
		return &userclient.UpgradePeerReview{
			Address: e.Address, ServerName: e.ServerName, PeerSHA256: hex.EncodeToString(e.Peer[:]),
			CA:          string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root})),
			Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.Identity.Certificate[0]})),
		}
	}
	review := userclient.UpgradeReview{
		Version: 1, Origin: origin, Registration: registration,
		Installer: *peer("installer", cfg.Installer, roots.installer),
	}
	if registration.Rollback != nil {
		review.Observer = peer("observer", cfg.Observer, roots.observer)
		review.Custodian = peer("custodian", cfg.Custodian, roots.custodian)
		if server := cfg.Confirmation; server != nil {
			// Here the operator serves the witness. Pin its client leaf
			// and install only the operator's server identity.
			review.Version = 2
			review.Confirmation = peer("confirmation", userclient.UpgradeEndpoint{
				Address: server.Listener.Addr().String(), Identity: server.Identity, Peer: server.Peer,
			}, roots.confirmation)
			review.ConfirmationCustody = peer("confirmation-custody", cfg.ConfirmationCustody, roots.confirmationCustody)
		}
		if err := os.Mkdir(filepath.Join(dir, "archive"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := json.Marshal(review)
	if err != nil {
		t.Fatal(err)
	}
	write("review.json", raw)
	digest := sha256.Sum256(raw)
	return dir, hex.EncodeToString(digest[:])
}

func checkUpgradeReviewArchive(t *testing.T, directory string, want upgradegrant.RollbackHeartbeatConfirmation) string {
	t.Helper()
	path := filepath.Join(directory, "archive", want.Registration.Binding.PlanSHA256+".confirmation")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var record struct {
		Version      int
		Confirmation upgradegrant.RollbackHeartbeatConfirmation
	}
	if json.Unmarshal(raw, &record) != nil || record.Version != 1 || record.Confirmation != want {
		t.Fatal("operator archive differs from released confirmation")
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

// Reopen the profile in a separate process. The child needs only its
// local profile and review files, never the parent database environment.
func runUpgradeCLI(ctx context.Context, exe string, profile userclient.Config, dir, pin string) error {
	if !filepath.IsAbs(exe) {
		return errors.New("expected absolute CLI path")
	}
	cmd := exec.CommandContext(ctx, exe, "user", "upgrade-coordinate", "--origin", profile.Origin, "--state-dir", profile.StateDirectory, "--ca-file", profile.CAFile, "--review-dir", dir, "--review-sha256", pin)
	cmd.Env = []string{"HOME=" + profile.StateDirectory}
	raw, err := cmd.CombinedOutput()
	if err != nil || string(raw) != "{\"upgrade_coordination\":\"completed\"}\n" {
		return errors.New("operator CLI failed or returned unexpected output")
	}
	return nil
}
