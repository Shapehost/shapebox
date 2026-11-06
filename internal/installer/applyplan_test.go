package installer

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixtureApplyPlan(t *testing.T) ApplyPlan {
	t.Helper()
	c, s := fixtureConfig(), fixtureSnapshot()
	s.Status = "PreflightPassed"
	s.Artifacts = []ArtifactObservation{{Kind: c.Artifacts[0].Kind, Path: c.Artifacts[0].Path, SHA256: c.Artifacts[0].SHA256, SizeBytes: 10}}
	base, err := BuildPlan(c, s)
	if err != nil {
		t.Fatal(err)
	}
	p := ApplyPlan{Version: 2, CreatedAt: time.Now().UTC(), Config: c, ConfigDigest: base.ConfigDigest, Snapshot: s, Agent: c.Artifacts[0], NodeConfigSource: c.NodeConfigFile, NodeConfigSHA256: strings.Repeat("c", 64), ServerCA: Artifact{"server-ca", "/etc/example/server.pem", strings.Repeat("d", 64)}, NodeCA: Artifact{"node-ca", "/etc/example/node.pem", strings.Repeat("e", 64)}}
	unit, err := NodeUnit(p)
	if err != nil {
		t.Fatal(err)
	}
	p.UnitSHA256 = digestBytes(unit)
	p.ProposedActions = proposedApplyActions(p)
	p.Digest, err = applyPlanDigest(p)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
func TestApplyPlanRoundTripAndTamper(t *testing.T) {
	p := fixtureApplyPlan(t)
	path := filepath.Join(t.TempDir(), "apply.json")
	if err := WriteApplyPlan(path, p); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadApplyPlan(path); err != nil {
		t.Fatal(err)
	}
	if err := WriteApplyPlan(path, p); err == nil {
		t.Fatal("overwrote apply plan")
	}
	p.Config.EnableService = true
	if err := ValidateApplyPlan(p); err == nil {
		t.Fatal("accepted changed enable policy")
	}
	p = fixtureApplyPlan(t)
	p.Version = 1
	if err := ValidateApplyPlan(p); err == nil {
		t.Fatal("accepted informational plan")
	}
	p = fixtureApplyPlan(t)
	p.UnitSHA256 = strings.Repeat("f", 64)
	p.Digest, _ = applyPlanDigest(p)
	if err := ValidateApplyPlan(p); err == nil {
		t.Fatal("accepted altered unit pin")
	}
}
func TestApplyPlanRejectsUnmetGate(t *testing.T) {
	if _, err := BuildApplyPlan(context.Background(), fixtureConfig(), fixtureSnapshot()); err == nil {
		t.Fatal("accepted blocked snapshot")
	}
}
func TestUnitFixedExecutableAndDataPathEscapes(t *testing.T) {
	p := fixtureApplyPlan(t)
	unit, err := NodeUnit(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"ExecStart=/opt/agents-cloud-node/releases/" + p.Agent.SHA256 + "/node-agent run --ensure-enrolled --config /etc/agents-cloud-node/node.json", "ReadWritePaths=" + p.Config.DataDir + "/node-agent", "NoNewPrivileges=yes", "CapabilityBoundingSet=", "PrivateDevices=yes"} {
		if !strings.Contains(string(unit), expected) {
			t.Fatal("missing unit constraint", expected)
		}
	}
	for _, bad := range []string{"/var/lib/with space", "/var/lib/%n", "/var/lib/a\nExecStart=/bin/sh"} {
		p.Config.DataDir = bad
		if _, err = NodeUnit(p); err == nil {
			t.Fatal("accepted unsafe unit path")
		}
	}
}
func TestServiceParsingAndCommandScope(t *testing.T) {
	b := []byte("LoadState=loaded\nActiveState=active\nSubState=running\nFragmentPath=/etc/systemd/system/agents-cloud-node.service\nUnitFileState=enabled\nDropInPaths=\nMainPID=123\n")
	s, err := parseServiceState(b)
	if err != nil || s.MainPID != 123 || s.ActiveState != "active" {
		t.Fatal(s, err)
	}
	for _, bad := range []string{string(b) + "MainPID=456\n", strings.ReplaceAll(string(b), "MainPID=123", "MainPID=-1"), "LoadState=loaded"} {
		if _, err = parseServiceState([]byte(bad)); err == nil {
			t.Fatal("accepted invalid observation")
		}
	}
	runner := SystemdRunner{}
	ctx := context.Background()
	if err = runner.Start(ctx, "sshd.service"); err == nil {
		t.Fatal("accepted arbitrary service")
	}
	if err = runner.Enable(ctx, "sshd.service"); err == nil {
		t.Fatal("accepted arbitrary enable")
	}
	if err = runner.VerifyUnit(ctx, "/tmp/arbitrary.service"); err == nil {
		t.Fatal("accepted arbitrary verify path")
	}
	if _, err = runner.Inspect(ctx, "sshd.service"); err == nil {
		t.Fatal("accepted arbitrary inspect")
	}
}

func TestPublicPlanInputRejectsSymlinkAndBounds(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(path, []byte("public"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readPublicPlanInput(path, 3); err == nil {
		t.Fatal("accepted oversized input")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readPublicPlanInput(link, 100); err == nil {
		t.Fatal("followed public input symlink")
	}
}
