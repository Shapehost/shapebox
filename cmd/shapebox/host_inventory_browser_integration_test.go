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
	"regexp"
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
	const viewerEmail = "viewer@example.test"
	const viewerPassword = "local inventory viewer fixture only"
	projects, err := svc.Projects(ctx, admin.SessionToken)
	check(err)
	if len(projects) != 1 {
		t.Fatal("expected bootstrap project")
	}
	viewer, err := svc.Provision(ctx, admin.SessionToken, strings.Repeat("3", 32), "user.create", auth.ProvisionSpec{Email: viewerEmail}, viewerPassword)
	check(err)
	_, err = svc.Provision(ctx, admin.SessionToken, strings.Repeat("4", 32), "member.set", auth.ProvisionSpec{ProjectID: projects[0].ID, UserID: viewer.UserID, Role: "viewer", ExpectedRole: "absent"}, "")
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
	policy, err := store.ApproveArtifacts(ctx, admin.User.ID, "lab", strings.Repeat("2", 32), *generation.Artifacts)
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
	// Even if Chromium exits before reporting the ticket ID, withdraw any
	// outstanding browser tickets in this isolated fixture.
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		rows, e := f.Owner.QueryContext(cleanup, "SELECT id FROM enrollment_tickets WHERE consumed_at IS NULL AND cancelled_at IS NULL")
		if e != nil {
			t.Error(e)
			return
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			if e = rows.Scan(&id); e != nil {
				t.Error(e)
				return
			}
			if _, e = store.CancelTicket(cleanup, admin.User.ID, id, enrollment.CancelWithdrawn); e != nil {
				t.Error(e)
			}
		}
		if e = rows.Err(); e != nil {
			t.Error(e)
		}
	}()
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
	check(send.Encode(map[string]string{"origin": server.URL, "pin": base64.StdEncoding.EncodeToString(pin[:]), "email": email, "password": password, "viewerEmail": viewerEmail, "viewerPassword": viewerPassword}))
	compare := func(n enrollment.Node) {
		t.Helper()
		check(send.Encode(n))
		if !scan.Scan() || scan.Text() != "checked" {
			t.Fatal("browser inventory failed", n.Sequence, n.State)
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
	current := read(3, "Ready")
	compare(current)
	// A current heartbeat and a successful smoke alone cannot make
	// a host Ready after its pool loses approval for these artifacts.
	check(store.RevokeArtifactPolicy(ctx, admin.User.ID, policy.ID))
	unapproved := read(3, "Validating")
	if !unapproved.LinuxSmokeCurrent || unapproved.ArtifactPolicyApproved || unapproved.ReadinessScope != "" || !unapproved.LastHeartbeat.Equal(*current.LastHeartbeat) {
		t.Fatal("artifact withdrawal did not isolate readiness")
	}
	compare(unapproved)
	heartbeat(4)
	fresh := read(4, "Validating")
	if !fresh.LastHeartbeat.After(*current.LastHeartbeat) || !fresh.LinuxSmokeCurrent || fresh.ArtifactPolicyApproved {
		t.Fatal("heartbeat changed artifact approval")
	}
	compare(fresh)
	_, err = store.ApproveArtifacts(ctx, admin.User.ID, "lab", strings.Repeat("5", 32), *generation.Artifacts)
	check(err)
	approved := read(4, "Ready")
	if !approved.LinuxSmokeCurrent || !approved.ArtifactPolicyApproved || !approved.LastHeartbeat.Equal(*fresh.LastHeartbeat) {
		t.Fatal("reapproval changed heartbeat or missed readiness")
	}
	compare(approved)
	if !scan.Scan() || !regexp.MustCompile("^ticket [0-9a-f]{32}$").MatchString(scan.Text()) {
		t.Fatal("browser ticket check failed")
	}
	id := strings.TrimPrefix(scan.Text(), "ticket ")
	var valid bool
	check(f.Owner.QueryRowContext(ctx, "SELECT pool='lab' AND requested_ttl_seconds=60 AND consumed_at IS NULL AND cancelled_at IS NULL FROM enrollment_tickets WHERE id=$1", id).Scan(&valid))
	if !valid {
		t.Fatal("unexpected ticket state")
	}
	check(run(append([]string{"user", "enrollment-ticket-cancel", "--ticket", id, "--reason", "withdrawn"}, conn...), io.Discard))
	check(send.Encode("cancelled"))
	check(stdin.Close())
	if !scan.Scan() || !regexp.MustCompile(`^[0-9]+([.][0-9]+){3}$`).MatchString(scan.Text()) {
		switch scan.Text() {
		case "ticket cancellation", "revoke cancellation", "viewer login", "viewer controls", "viewer authorization":
			t.Fatal("browser check failed during", scan.Text())
		default:
			t.Fatal("missing browser version")
		}
	}
	t.Log("Chromium", scan.Text())
	check(cmd.Wait())
	read(4, "Ready")
	check(f.Owner.QueryRowContext(ctx, "SELECT count(*)=2 AND count(*) FILTER (WHERE id=$1 AND cancelled_at IS NOT NULL AND consumed_at IS NULL)=1 FROM enrollment_tickets", id).Scan(&valid))
	if !valid {
		t.Fatal("unexpected ticket inventory after viewer checks")
	}
	check(run(append([]string{"user", "logout"}, conn...), io.Discard))
}
