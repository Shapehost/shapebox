package serviceinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Re-seal each substitution. Every generated file passes WritePlan, so the
// verifier has to compare the independent inputs even for a valid Go digest.
func TestReleaseNPlanReview(t *testing.T) {
	python, verifier := os.Getenv("SHAPEBOX_TEST_PYTHON"), os.Getenv("SHAPEBOX_TEST_PLAN_REVIEW")
	if python == "" || verifier == "" {
		t.Skip("requires SHAPEBOX_TEST_PYTHON and SHAPEBOX_TEST_PLAN_REVIEW")
	}
	if !filepath.IsAbs(python) || !filepath.IsAbs(verifier) {
		t.Fatal("absolute tool paths required")
	}
	fixture := func() Plan {
		p := envelopeFixture()
		p.Config.Installer.EnableService = true
		p.Config.Installer.MinMemoryBytes, p.Config.Installer.MinDiskBytes = 1<<30, 4<<30
		p.Config.ResourcePolicy.Host.RuntimeBudgetBytes = 5 << 30
		r := p.Config.Runtime
		r.Capacity.MemoryMiB, r.Capacity.DiskMiB = 2560, 12288
		q := r.QualificationReserve
		q.VCPUs, q.MemoryMiB, q.DiskMiB = 2, 2560, 12288
		const dir = "/etc/shapebox-input/"
		p.Config.Installer.NodeConfigFile = dir + "node.json"
		p.NodeConfig.Path = p.Config.Installer.NodeConfigFile
		p.ServerCA.Path, p.NodeCA.Path = dir+"server-ca.pem", dir+"node-ca.pem"
		p.HelperPreflight.Path = dir + "preflight.json"
		p.Config.HelperPreflightFile = p.HelperPreflight.Path
		p.RuntimeTrust.Path = dir + "runtime-trust.json"
		p.Config.Runtime.TrustFile = p.RuntimeTrust.Path
		p.SmokeProfile.Path = dir + "smoke-profile.json"
		p.Config.SmokeProfileFile = p.SmokeProfile.Path
		p.Config.ManagedIPv4Forwarding = true
		p.Forwarding = &ForwardingPlan{Before: forwardingFixture(), Unit: networkUnit(p)}
		p.Forwarding.Before.Values["default/accept_redirects"] = 1
		// The live inventory also lists devices without IPv4 configuration.
		p.Forwarding.Before.Interfaces["other0"] = 3
		p.Snapshot.BootID, p.Snapshot.Kernel = p.Forwarding.Before.BootID, p.Forwarding.Before.Kernel
		p.Snapshot.FilesystemUUID = "11111111-2222-3333-4444-555555555555"
		p.Snapshot.MemoryAvailableBytes, p.Snapshot.DiskAvailableBytes = 2<<30, 10<<30
		return sealFixture(p)
	}
	base := fixture()
	base.Snapshot.ObservedAt = base.Snapshot.ObservedAt.Add(-time.Nanosecond)
	base.Snapshot.MemoryAvailableBytes += 1024
	base.Snapshot.DiskAvailableBytes++
	var batch bytes.Buffer
	enc := json.NewEncoder(&batch)
	if err := enc.Encode(base); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, tc := range []struct {
		name   string
		change func(*Plan)
	}{
		{"match", func(*Plan) {}},
		{"two-nics", func(p *Plan) { fillTwoNICForwarding(&p.Forwarding.Before) }},
		{"config", func(p *Plan) { p.Config.HelperMemoryLimit = true }},
		{"automatic", func(p *Plan) { p.AutomaticQualification = false }},
		{"mount", func(p *Plan) { p.Snapshot.MountID = "88" }},
		{"forwarding", func(p *Plan) { p.Forwarding.Before.Kernel = "6.8.9" }},
		{"missing-default-redirects", func(p *Plan) { delete(p.Forwarding.Before.Values, "default/accept_redirects") }},
		{"missing-link-redirects", func(p *Plan) { delete(p.Forwarding.Before.Values, "eth0/accept_redirects") }},
		{"missing-link-forwarding", func(p *Plan) { delete(p.Forwarding.Before.Values, "eth0/forwarding") }},
		{"incomplete-link", func(p *Plan) { p.Forwarding.Before.Values["other0/rp_filter"] = 2 }},
		{"memory", func(p *Plan) { p.Snapshot.MemoryAvailableBytes = 0 }},
		{"disk", func(p *Plan) { p.Snapshot.DiskAvailableBytes = 0 }},
		{"time", func(p *Plan) { p.Snapshot.ObservedAt = p.Snapshot.ObservedAt.Add(-time.Second) }},
		{"node", func(p *Plan) { p.NodeConfig.SHA256 = strings.Repeat("0", 64) }},
		{"smoke", func(p *Plan) { p.SmokeProfile.SHA256 = strings.Repeat("0", 64) }},
		{"trust", func(p *Plan) { p.RuntimeTrust.SHA256 = strings.Repeat("0", 64) }},
		{"helper", func(p *Plan) { p.HelperPreflight.SHA256 = strings.Repeat("0", 64) }},
		{"server-ca", func(p *Plan) { p.ServerCA.Path = "/etc/other.pem" }},
		{"node-ca", func(p *Plan) { p.NodeCA.SHA256 = strings.Repeat("0", 64) }},
	} {
		p := fixture()
		tc.change(&p)
		p.NodeUnit, p.HelperUnit = renderUnits(p)
		p.ProposedActions = actions(p)
		p.Digest = planHash(p)
		path := filepath.Join(dir, tc.name)
		if err := WritePlan(path, p); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if tc.name == "two-nics" {
			raw, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(raw, encodedPlanFixture(t, p, false)) {
				t.Fatalf("expected a compact two-interface plan, got %d bytes: %v", len(raw), err)
			}
		}
		if err := enc.Encode([]string{path, p.Digest}); err != nil {
			t.Fatal(err)
		}
	}
	const script = `
import json, sys, tempfile
from pathlib import Path
sys.path.insert(0, str(Path('../../scripts/lab').resolve()))
import release_n_lab02_install_v4 as tool
base = json.loads(next(sys.stdin))
verifier = Path(sys.argv[1])
tool.check_services(base['config'], base['config']['installer'], base, base['snapshot'])
inputs = dict(enable_service=True, relay_project_percent=50, node_sha256=base['node_config']['sha256'],
              smoke_profile_sha256=base['smoke_profile']['sha256'], preflight_sha256=base['helper_preflight']['sha256'],
              runtime_trust_sha256=base['runtime_trust']['sha256'])
policy = dict(verifier_sha256=tool.build.sha_file(verifier), server_ca_sha256=base['server_ca']['sha256'],
              node_ca_sha256=base['node_ca']['sha256'])
with tempfile.TemporaryDirectory(dir=sys.argv[2]) as d:
    dest = Path(d) / 'service-plan.json'
    def check(name, data, pin):
        dest.write_bytes(data)
        dest.chmod(0o600)
        pins = dict(policy, file_sha256=tool.digest(data), plan_sha256=pin)
        try:
            tool.check_service_plan(dest.parent, pins, verifier, inputs, base['config'], base['snapshot'])
        except tool.Refused as exc:
            if name in ('match', 'two-nics') or 'canonical Go plan' not in str(exc):
                raise
        else:
            if name not in ('match', 'two-nics'):
                raise AssertionError(name)
    for line in sys.stdin:
        path, pin = json.loads(line)
        data = Path(path).read_bytes()
        check(Path(path).name, data, pin)
        if Path(path).name == 'match':
            check('trailing', data + b' ', pin)
            check('digest', data, '0' * 64)
            check('unit', data.replace(b'User=61002', b'User=61001'), pin)
`
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, python, "-I", "-B", "-W", "error", "-c", script, verifier, dir)
	cmd.Stdin = &batch
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
