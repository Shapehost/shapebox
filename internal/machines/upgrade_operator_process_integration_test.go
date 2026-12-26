//go:build integration && (linux || darwin)

package machines_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/userclient"
)

// Run the actual dashboard with no inherited database settings. Its only
// extra descriptor is the observer endpoint. Wait for shutdown before the
// fixture drops its schema or removes the protected config files.
func upgradeProcess(t *testing.T, f machines.UpgradeHTTPFixture, pair *upgradeObserverPair, exe, dir string) userclient.Config {
	t.Helper()
	if !filepath.IsAbs(exe) {
		t.Fatal("expected absolute control-plane executable")
	}
	path, profile := upgradeProcessConfig(t, dir, upgradeProcessDB(t, f.DB), f.NodeCA, f.NodeCAKey)
	file, err := pair.server.File()
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	// Keep the process lifetime separate from the operator request context.
	ctx, cancel := context.WithTimeout(context.Background(), 65*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, exe, "--config", path, "--upgrade-observer-fd=3")
	cmd.Env = []string{"HOME=" + dir, "GOMAXPROCS=2"}
	cmd.Dir = dir
	cmd.ExtraFiles = []*os.File{file}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal("starting control plane", err)
	}
	t.Cleanup(func() {
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			cancel()
		}
		if err := cmd.Wait(); err != nil {
			t.Errorf("control plane did not shut down cleanly: %v", err)
			return
		}
		t.Log("compiled control plane stopped cleanly")
	})
	if file.Close() != nil || pair.server.Close() != nil {
		t.Fatal("closing parent copies of observer socket")
	}
	scanner := bufio.NewScanner(io.LimitReader(out, 1024))
	if !scanner.Scan() || scanner.Text() != "Shapebox control plane is serving" {
		t.Fatal("control plane did not report readiness")
	}
	return profile
}

// Exercise the same sequence without a certificate, with the enrolled
// node, and once more as a duplicate. Only the middle request may advance
// the stored heartbeat. Never load the administrator profile on this path.
func upgradeProcessHeartbeat(t *testing.T, ctx context.Context, f machines.UpgradeHTTPFixture, profile userclient.Config) time.Time {
	t.Helper()
	roots := x509.NewCertPool()
	pem, err := os.ReadFile(profile.CAFile)
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		t.Fatal("missing test dashboard CA")
	}
	post := func(want int, certs ...tls.Certificate) enrollment.Node {
		t.Helper()
		tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: certs}, DisableKeepAlives: true}
		defer tr.CloseIdleConnections()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, profile.Origin+"/v1/nodes/heartbeat", bytes.NewReader(f.HeartbeatBody))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal("node heartbeat", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("heartbeat status %d, want %d", resp.StatusCode, want)
		}
		var node enrollment.Node
		if want == http.StatusOK {
			if err := json.NewDecoder(io.LimitReader(resp.Body, 65536)).Decode(&node); err != nil || node.ID != f.Request.Node() || node.Sequence != f.Sequence || node.LastHeartbeat == nil {
				t.Fatal("wrong node heartbeat result")
			}
		}
		return node
	}
	post(http.StatusUnauthorized)
	node := post(http.StatusOK, f.NodeTLS)
	post(http.StatusConflict, f.NodeTLS)
	var accepted time.Time
	var sequence int64
	if err := f.DB.QueryRowContext(ctx, "SELECT last_heartbeat_at,last_sequence FROM nodes WHERE id=$1", node.ID).Scan(&accepted, &sequence); err != nil || sequence != node.Sequence || !accepted.Equal(*node.LastHeartbeat) {
		t.Fatal("heartbeat changed after duplicate")
	}
	t.Log("verified mutual TLS node heartbeat")
	return accepted
}
