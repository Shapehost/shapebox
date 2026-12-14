//go:build integration

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/httpapi"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/rolesplittest"
	"github.com/shapehost/shapebox/internal/transitiontest"
)

// A populated R5 rehearsal. The qualification is synthetic, but both clients
// read the same live PostgreSQL view through separate local HTTPS logins.
func TestStandaloneHostInventoryBrowser(t *testing.T) {
	if os.Getenv("SHAPEBOX_STANDALONE_BROWSER") != "1" {
		t.Skip("requires opt-in Chromium and Playwright")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	f := rolesplittest.New(t)
	if f.OwnerURL == "" {
		t.Skip("requires a postgres:// test URL")
	}
	path := splitConfig(t, f, true, 0600)
	check(run([]string{"db", "migrate", "--config", path}, io.Discard))
	svc := auth.NewService(f.Runtime)
	token, err := auth.GenerateToken()
	check(err)
	check(svc.IssueBootstrap(ctx, token, 15*time.Minute))
	const email = "inventory@example.test"
	const password = "local host inventory fixture only"
	admin, err := svc.RedeemBootstrap(ctx, token, email, password, "Fixture")
	check(err)
	ca, key, err := nodepki.GenerateCA()
	check(err)
	issuer, err := nodepki.LoadIssuer(ca, key)
	check(err)
	store := enrollment.NewStore(f.Runtime, issuer)
	ticket, err := store.Issue(ctx, admin.User.ID, "lab", "inventory", time.Minute)
	check(err)
	_, csr, err := nodepki.GenerateAgentCSR()
	check(err)
	identity, err := store.Redeem(ctx, ticket.Token, csr)
	check(err)
	block, _ := pem.Decode(identity.CertificatePEM)
	if block == nil {
		t.Fatal("missing node certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	check(err)
	generation := transitiontest.QualificationLane()
	caps, err := json.Marshal(map[string]string{"host_generation_sha256": generation.SHA256(), "label": "fixture <test>"})
	check(err)
	heartbeat := func(sequence int64) {
		t.Helper()
		_, err := store.Heartbeat(ctx, cert, sequence, caps)
		check(err)
	}
	heartbeat(1)
	challenge, err := store.Challenge(ctx, cert, strings.Repeat("1", 32), generation.SHA256())
	check(err)
	receipt := transitiontest.QualificationReceipt(generation, challenge.ID)
	receipt.StartedAt = challenge.IssuedAt.Add(time.Millisecond)
	receipt.CompletedAt = challenge.IssuedAt.Add(2 * time.Millisecond)
	_, err = store.AcceptQualification(ctx, cert, receipt)
	check(err)
	_, err = store.ApproveArtifacts(ctx, admin.User.ID, "lab", strings.Repeat("2", 32), *generation.Artifacts)
	check(err)

	server := httptest.NewUnstartedServer(nil)
	defer server.Close()
	cfg, err := config.Load(path)
	check(err)
	cfg.DevLoopback = false
	cfg.Listen = server.Listener.Addr().String()
	cfg.ExternalOrigin = "https://" + cfg.Listen
	cfg.TLSCertFile, cfg.TLSKeyFile = "/fixture/cert", "/fixture/key"
	server.Config.Handler, err = httpapi.NewWithMachines(svc, cfg, store, machines.NewStore(f.Runtime))
	check(err)
	server.StartTLS()
	state, err := filepath.EvalSymlinks(t.TempDir())
	check(err)
	check(os.Chmod(state, 0700))
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	check(os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600))
	conn := []string{"--origin", server.URL, "--ca-file", caFile, "--state-dir", state}
	check(userCommandInput(append([]string{"login", "--email", email, "--password-stdin"}, conn...), strings.NewReader(password+"\n"), io.Discard))
	read := func(sequence int64, state string) enrollment.Node {
		t.Helper()
		var buf bytes.Buffer
		check(run(append([]string{"user", "nodes"}, conn...), &buf))
		var list struct {
			Nodes []enrollment.Node `json:"nodes"`
		}
		check(json.Unmarshal(buf.Bytes(), &list))
		if len(list.Nodes) != 1 {
			t.Fatal("expected one host")
		}
		n := list.Nodes[0]
		if n.ID != identity.NodeID || n.Pool != "lab" || n.Sequence != sequence || n.State != state || n.LastHeartbeat == nil || (n.ReadinessScope == "linux_microvm") != (state == "Ready") {
			t.Fatal("unexpected CLI inventory at", sequence, state)
		}
		return n
	}

	// Hand off only the CLI observation for the current phase. Wait for the
	// browser before changing the host, so a stale row cannot pass a refresh.
	cmd := exec.CommandContext(ctx, "node", "testdata/host_inventory.mjs")
	stdin, err := cmd.StdinPipe()
	check(err)
	stdout, err := cmd.StdoutPipe()
	check(err)
	check(cmd.Start())
	defer func() {
		stdin.Close()
		if cmd.ProcessState == nil {
			cancel()
			cmd.Wait()
		}
	}()
	pin := sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)
	send := json.NewEncoder(stdin)
	scan := bufio.NewScanner(stdout)
	check(send.Encode(map[string]string{"origin": server.URL, "pin": base64.StdEncoding.EncodeToString(pin[:]), "email": email, "password": password}))
	compare := func(n enrollment.Node) {
		t.Helper()
		check(send.Encode(n))
		if !scan.Scan() || scan.Text() != "checked" {
			t.Fatal("browser inventory failed", n.Sequence, n.State, scan.Text())
		}
	}
	first := read(1, "Ready")
	compare(first)
	// The R5 checklist calls for two explicit refreshes about a minute apart.
	compare(first)
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-time.After(time.Minute):
	}
	heartbeat(2)
	next := read(2, "Ready")
	if !next.LastHeartbeat.After(*first.LastHeartbeat) || !next.ExpiresAt.Equal(first.ExpiresAt) || !bytes.Equal(next.Capabilities, first.Capabilities) {
		t.Fatal("heartbeat did not advance cleanly")
	}
	compare(next)
	// Simulate expiry without pausing the suite for the two-minute TTL.
	_, err = f.Owner.ExecContext(ctx, "UPDATE nodes SET last_heartbeat_at=clock_timestamp()-interval '3 minutes' WHERE id=$1", identity.NodeID)
	check(err)
	compare(read(2, "Validating"))
	heartbeat(3)
	compare(read(3, "Ready"))
	check(stdin.Close())
	if !scan.Scan() {
		t.Fatal("missing browser version")
	}
	t.Log("Chromium", scan.Text())
	check(cmd.Wait())
	check(run(append([]string{"user", "logout"}, conn...), io.Discard))
}
