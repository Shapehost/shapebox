package serviceinstall

import (
	"context"
	"encoding/json"
	"github.com/ccycv/agents-cloud/internal/installer"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixturePlan() Plan {
	a := installer.Artifact{Kind: "node-agent", Path: "/opt/source/node-agent", SHA256: strings.Repeat("a", 64)}
	c := Config{Installer: installer.Config{DataDir: "/var/lib/test-service-data", Artifacts: []installer.Artifact{a}, MinMemoryBytes: 1, MinDiskBytes: 1, NodeConfigFile: "/etc/source/node.json"}, HelperPreflightFile: "/etc/source/preflight.json"}
	p := Plan{Version: 1, CreatedAt: time.Now().UTC(), Config: c, Agent: a, Account: requiredAccount, NodeConfig: Pin{c.Installer.NodeConfigFile, strings.Repeat("b", 64)}, ServerCA: Pin{"/etc/source/server.pem", strings.Repeat("c", 64)}, NodeCA: Pin{"/etc/source/node.pem", strings.Repeat("d", 64)}, HelperPreflight: Pin{c.HelperPreflightFile, strings.Repeat("e", 64)}, Snapshot: installer.Snapshot{Status: "PreflightPassed", ObservedAt: time.Now().UTC(), DataDir: c.Installer.DataDir, MachineIDHash: strings.Repeat("f", 64), MountID: "42", DataInode: 12, Artifacts: []installer.ArtifactObservation{{Kind: a.Kind, Path: a.Path, SHA256: a.SHA256, SizeBytes: 10}}}}
	p.NodeUnit, p.HelperUnit = renderUnits(p)
	p.ProposedActions = actions(p)
	p.Digest = planHash(p)
	return p
}
func TestReviewablePlanRejectsTamperingAndPrivilegeChanges(t *testing.T) {
	p := fixturePlan()
	if e := ValidatePlan(p); e != nil {
		t.Fatal(e)
	}
	for _, mutate := range []func(*Plan){func(p *Plan) { p.NodeUnit = strings.ReplaceAll(p.NodeUnit, "User=61002", "User=root") }, func(p *Plan) {
		p.HelperUnit = strings.ReplaceAll(p.HelperUnit, "TimeoutStopSec=40s", "TimeoutStopSec=1s")
	}, func(p *Plan) { p.Account.UID = 0 }, func(p *Plan) { p.Config.Installer.DataDir = "/var/lib/x%h" }, func(p *Plan) { p.ProposedActions = nil }, func(p *Plan) { p.Snapshot.Status = "Blocked" }} {
		changed := fixturePlan()
		mutate(&changed)
		changed.Digest = planHash(changed)
		if e := ValidatePlan(changed); e == nil {
			t.Fatal("accepted changed scope despite regenerated digest")
		}
	}
	p.Config.Installer.EnableService = true
	if e := ValidatePlan(p); e == nil {
		t.Fatal("accepted unsigned policy mutation")
	}
}
func TestPlanExclusivePrivateAndBounded(t *testing.T) {
	p := fixturePlan()
	path := filepath.Join(t.TempDir(), "plan.json")
	if e := WritePlan(path, p); e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	info, e := os.Stat(path)
	if e != nil || info.Mode().Perm() != 0600 {
		t.Fatal("plan not private")
	}
	var read Plan
	if e = decode(b, &read); e != nil {
		t.Fatal(e)
	}
	if e = ValidatePlan(read); e != nil {
		t.Fatal(e)
	}
	if e = WritePlan(path, p); e == nil {
		t.Fatal("overwrote reviewable plan")
	}
	after, _ := os.ReadFile(path)
	if string(after) != string(b) {
		t.Fatal("existing plan changed")
	}
	if strings.Contains(string(b), "ticket_sha256") || strings.Contains(string(b), "password") {
		t.Fatal("plan published credential material")
	}
	p.Snapshot.Kernel = strings.Repeat("x", maxJSON)
	p.Digest = planHash(p)
	if e = WritePlan(filepath.Join(filepath.Dir(path), "large.json"), p); e == nil {
		t.Fatal("accepted unreadably large plan")
	}
}
func TestAccountPolicyRejectsPrivilegeAndIdentityDrift(t *testing.T) {
	passwd := "agents-cloud:x:61002:61002::/nonexistent:/usr/sbin/nologin"
	group := "agents-cloud:x:61002:"
	groups := "agents-cloud 61002"
	for _, membership := range []string{groups, "agents-cloud         \n"} {
		if a, e := parseAccount(passwd, group, membership); e != nil || a != requiredAccount {
			t.Fatal(a, e)
		}
	}
	for _, tc := range [][3]string{{strings.ReplaceAll(passwd, ":61002:", ":0:"), group, groups}, {strings.ReplaceAll(passwd, "/usr/sbin/nologin", "/bin/bash"), group, groups}, {passwd, group, groups + " 27"}, {passwd, "other:x:61002:", groups}, {strings.ReplaceAll(passwd, "/nonexistent", "/home/user"), group, groups}} {
		if _, e := parseAccount(tc[0], tc[1], tc[2]); e == nil {
			t.Fatal("accepted unexpected account")
		}
	}
}
func TestSplitUnitsKeepCredentialsAndStateBoundaries(t *testing.T) {
	p := fixturePlan()
	for _, text := range []string{"User=61002", "Group=61002", "LoadCredential=node.json:/etc/agents-cloud-services/node.json", "LoadCredential=ticket:/etc/agents-cloud-services/ticket", "BindPaths=" + p.Config.Installer.DataDir + "/service-agent:/var/lib/agents-cloud-node", "CapabilityBoundingSet=\n", "NoNewPrivileges=yes"} {
		if !strings.Contains(p.NodeUnit, text) {
			t.Fatal("missing node isolation", text)
		}
	}
	for _, text := range []string{"User=root", "Group=61002", "RuntimeDirectoryMode=0750", "TimeoutStopSec=40s"} {
		if !strings.Contains(p.HelperUnit, text) {
			t.Fatal("missing helper contract", text)
		}
	}
	if strings.Contains(p.HelperUnit, "NoNewPrivileges=yes") {
		t.Fatal("helper cannot launch privileged jailer")
	}
}
func TestSystemctlScopeRejectsArbitraryActions(t *testing.T) {
	for _, tc := range []struct{ action, unit string }{{"restart", "agents-cloud-node.service"}, {"start", "ssh.service"}, {"enable", "../other.service"}} {
		if e := runSystemctl(context.Background(), tc.action, tc.unit); e == nil {
			t.Fatal("accepted arbitrary service action")
		}
	}
}
func TestTicketRecordOmitsDigest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ticket")
	if e := os.WriteFile(path, []byte("sensitive-ticket"), 0600); e != nil {
		t.Fatal(e)
	}
	r, e := recordPath(path, 0600, true)
	if e != nil {
		t.Fatal(e)
	}
	b, _ := json.Marshal(r)
	if r.SHA256 != "" || strings.Contains(string(b), "sensitive-ticket") {
		t.Fatal("ticket recorded beyond inode metadata")
	}
}

func TestReplayCannotOmitArtifactHashOrWidenMode(t *testing.T) {
	p := fixturePlan()
	r := record{Path: releaseRoot + "/releases/" + p.Agent.SHA256 + "/node-agent", SHA256: p.Agent.SHA256, Mode: 0555, UID: 0}
	if err := validateFileRecord(p, r); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*record){func(r *record) { r.SHA256 = "" }, func(r *record) { r.SHA256 = strings.Repeat("b", 64) }, func(r *record) { r.Mode = 0777 }, func(r *record) { r.UID = UID }} {
		bad := r
		mutate(&bad)
		if validateFileRecord(p, bad) == nil {
			t.Fatal("accepted weakened completion record")
		}
	}
}

func TestHelperOwnsDelegationAndNodeRemainsUnprivileged(t *testing.T) {
	p := fixturePlan()
	if !strings.Contains(p.HelperUnit, "\nDelegate=cpu memory pids\n") || strings.Contains(p.HelperUnit, "DelegateSubgroup=") {
		t.Fatal("missing portable explicit delegation")
	}
	if strings.Contains(p.NodeUnit, "\nDelegate=") || !strings.Contains(p.NodeUnit, "ProtectControlGroups=yes") {
		t.Fatal("node gained cgroup authority")
	}
	p.HelperUnit = strings.ReplaceAll(p.HelperUnit, "Delegate=cpu memory pids", "Delegate=yes")
	p.Digest = planHash(p)
	if ValidatePlan(p) == nil {
		t.Fatal("unreviewed delegation expansion accepted")
	}
}
