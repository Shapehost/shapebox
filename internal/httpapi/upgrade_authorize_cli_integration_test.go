//go:build integration && (linux || darwin)

package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/pem"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/runtimeartifacts"
	"github.com/shapehost/shapebox/internal/userclient"
)

// Run against an already built CLI in the isolated integration environment.
// The same issuer must recover the first grant under a fresh login and
// independent successor head, without a second signing or audit event.
func TestUpgradeAuthorizationCLI(t *testing.T) {
	bin := os.Getenv("SHAPEBOX_UPGRADE_CLI")
	if bin == "" {
		t.Skip("set SHAPEBOX_UPGRADE_CLI to the built shapebox executable")
	}
	if !filepath.IsAbs(bin) || filepath.Clean(bin) != bin {
		t.Fatal("expected a clean absolute CLI path")
	}
	testUpgradeAuthorizationHTTP(t, func(h *Handler, review *machines.UpgradeAuthorizationReview, target runtimeartifacts.RuntimeArtifacts, key, grant string) {
		ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
		defer cancel()
		review.Observer = ctx
		server := httptest.NewUnstartedServer(h)
		// The prior requests used the in-process fixture origin. Move that
		// same fully configured handler to an ephemeral loopback TLS port.
		h.host = server.Listener.Addr().String()
		h.origin = "https://" + h.host
		server.StartTLS()
		defer server.Close()
		root, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil || os.Chmod(root, 0700) != nil {
			t.Fatal("private test directory")
		}
		ca := filepath.Join(root, "ca.pem")
		if os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600) != nil {
			t.Fatal("fixture certificate")
		}
		file := filepath.Join(root, "target.json")
		raw := authzJSON(userclient.UpgradeAuthorizationTarget{
			Version: 1, Origin: server.URL, Actor: review.Actor, KeySHA256: review.KeySHA256, Class: "ii", Proposal: review.Proposal,
			ExecutionPublicKey: review.Head.PublicKey, CPRelease: review.Pins.CPRelease, PreviousRelease: review.Pins.PreviousRelease,
			CPSchemaVersion: review.Pins.CPSchemaVersion, StoppedMachines: 0, Artifacts: target,
		})
		if os.WriteFile(file, []byte(raw), 0600) != nil {
			t.Fatal("fixture target")
		}
		call := func(action string, flags ...string) []byte {
			t.Helper()
			args := []string{"user", action, "--origin", server.URL, "--ca-file", ca, "--state-dir", filepath.Join(root, "session")}
			cmd := exec.CommandContext(ctx, bin, append(args, flags...)...)
			cmd.Dir = root
			cmd.Env = []string{"HOME=" + root}
			if action == "login" {
				cmd.Stdin = strings.NewReader(policyPassword + "\n")
			}
			output, err := cmd.Output()
			if err != nil {
				t.Fatalf("user %s failed: %v", action, err)
			}
			return output
		}
		call("login", "--email", "admin@example.test", "--password-stdin")
		got := call("node-upgrade-authorize", "--node", review.Proposal.NodeID, "--class", "ii", "--target-artifacts", file, "--review-sha256", fmt.Sprintf("%x", sha256.Sum256([]byte(raw))), "--request", key)
		if string(got) != grant {
			t.Fatal("CLI changed the authenticated response")
		}
	})
}
