//go:build integration

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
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
)

func TestStandaloneMembershipBrowser(t *testing.T) {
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
	const email = "admin@example.test"
	const password = "local membership fixture only"
	admin, err := svc.RedeemBootstrap(ctx, token, email, password, "Fixture")
	check(err)
	ca, key, err := nodepki.GenerateCA()
	check(err)
	issuer, err := nodepki.LoadIssuer(ca, key)
	check(err)
	store := enrollment.NewStore(f.Runtime, issuer)
	// Place the editable account and project past a full page of synthetic rows.
	const project = "ffffffffffffffffffffffffffffffff"
	const target = "fffffffffffffffffffffffffffffffe"
	const owner = "fffffffffffffffffffffffffffffffd"
	const disabled = "fffffffffffffffffffffffffffffffc"
	_, err = f.Owner.ExecContext(ctx, `
INSERT INTO auth_users(id,email,password_hash,platform_admin)
SELECT lpad(to_hex(i),32,'0'), 'fixture'||i||'@example.test',password_hash,false FROM auth_users CROSS JOIN generate_series(1,256) i WHERE platform_admin;
INSERT INTO projects(id,name) SELECT lpad(to_hex(i),32,'0'),'Fixture '||i FROM generate_series(1,256) i;`)
	check(err)
	_, err = f.Owner.ExecContext(ctx, "INSERT INTO projects(id,name) VALUES($1,'Membership fixture')", project)
	check(err)
	for id, name := range map[string]string{owner: "owner", target: "target", disabled: "disabled"} {
		_, err = f.Owner.ExecContext(ctx, `INSERT INTO auth_users(id,email,password_hash,platform_admin,disabled_at)
 SELECT $1,$2,password_hash,false,CASE WHEN $3 THEN now() END FROM auth_users WHERE id=$4`, id, name+"@example.test", id == disabled, admin.User.ID)
		check(err)
	}
	_, err = f.Owner.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role)
SELECT $1,id,CASE WHEN id=$2 THEN 'owner' ELSE 'viewer' END FROM auth_users WHERE NOT platform_admin AND id<>$3`, project, owner, target)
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
	cmd := exec.CommandContext(ctx, "node", "testdata/membership.mjs")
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
	check(send.Encode(map[string]string{"origin": server.URL, "pin": base64.StdEncoding.EncodeToString(pin[:]), "email": email, "password": password, "project": project, "owner": owner, "target": target, "disabled": disabled}))
	for step, want := range []string{"", "viewer", "operator", "", "operator", "operator"} {
		if !scan.Scan() || scan.Text() != "checked" {
			t.Fatal("browser failed at", scan.Text())
		}
		if step == 4 {
			args := []string{"member-set", "--project", project, "--user", target, "--request", "parallel-grant", "--spec-stdin"}
			check(userCommandInput(append(args, conn...), strings.NewReader(`{"role":"operator"}`), io.Discard))
		}
		var after, role string
		for page := 0; page < 2; page++ {
			args := []string{"user", "project-members", "--project", project}
			if page > 0 {
				args = append(args, "--after", after)
			}
			var buf bytes.Buffer
			check(run(append(args, conn...), &buf))
			var list auth.ProvisionInventory
			check(json.Unmarshal(buf.Bytes(), &list))
			if list.Truncated != (page == 0) || len(list.Entries) == 0 {
				t.Fatal("unexpected member pagination")
			}
			for _, row := range list.Entries {
				if row.ID <= after {
					t.Fatal("member order")
				}
				after = row.ID
				if row.ID == target {
					role = row.Role
				}
			}
		}
		if role != want {
			t.Fatalf("CLI role %q, want %q", role, want)
		}
		check(send.Encode(true))
	}
	check(stdin.Close())
	if !scan.Scan() {
		t.Fatal("missing browser version")
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal("browser failed at", scan.Text(), err)
	}
	t.Log("Chromium", scan.Text())
	check(run(append([]string{"user", "logout"}, conn...), io.Discard))
}
