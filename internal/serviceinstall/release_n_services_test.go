package serviceinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Compare the shared rules with the real service-plan validator. The offline
// desktop profile also has narrower input paths and minimum tenant capacity.
func TestReleaseNServices(t *testing.T) {
	python := os.Getenv("SHAPEBOX_TEST_PYTHON")
	if python == "" {
		t.Skip("set SHAPEBOX_TEST_PYTHON to an absolute Python 3.12 executable")
	}
	if !filepath.IsAbs(python) {
		t.Fatal("absolute Python executable required")
	}
	var batch bytes.Buffer
	enc := json.NewEncoder(&batch)
	for _, tc := range []struct {
		name   string
		valid  bool
		change func(*Plan)
	}{
		{"exact", true, func(*Plan) {}},
		{"helper limit", true, func(p *Plan) { p.Config.HelperMemoryLimit = true }},
		{"no envelope", false, func(p *Plan) { p.Config.ResourceEnvelope = false }},
		{"wrong helper", false, func(p *Plan) { p.Config.ResumeRetirementPolicy.HistoricalHelperPath = "/tmp/helper" }},
		{"UID", false, func(p *Plan) { p.Config.Runtime.Capacity.UIDBase = 65535 }},
		{"GID", false, func(p *Plan) { p.Config.Runtime.Capacity.GIDBase = 1<<30 + 1 }},
		{"CPU", false, func(p *Plan) { p.Config.Runtime.Capacity.VCPUs = 17 }},
		{"disk", false, func(p *Plan) { p.Config.Runtime.Capacity.DiskMiB = 1<<30 + 1 }},
		{"fleet memory", false, func(p *Plan) { p.Config.Runtime.Capacity.MemoryMiB++ }},
		{"total", false, func(p *Plan) { p.Snapshot.MemoryTotalBytes-- }},
		{"overflow", false, func(p *Plan) { p.Snapshot.MemoryTotalBytes = 1 << 63 }},
		{"runtime", false, func(p *Plan) { p.Config.ResourcePolicy.Host.RuntimeBudgetBytes-- }},
		{"reserve", false, func(p *Plan) { p.Config.ResourcePolicy.Host.NodeReserveBytes-- }},
		{"swap", false, func(p *Plan) { p.Config.ResourcePolicy.Node.SwapMaxBytes = 1 }},
		{"slots", false, func(p *Plan) { p.Config.ResourcePolicy.Node.TransferSlots = 2 }},
		{"version", false, func(p *Plan) { p.Config.ResourcePolicy.Version = 2 }},
	} {
		p := retirementFixture()
		p.Config.Installer.EnableService = true
		p.HelperPreflight.Path = "/etc/shapebox-input/preflight.json"
		p.Config.HelperPreflightFile = p.HelperPreflight.Path
		p.SmokeProfile.Path = "/etc/shapebox-input/smoke-profile.json"
		p.Config.SmokeProfileFile = p.SmokeProfile.Path
		p.RuntimeTrust.Path = "/etc/shapebox-input/runtime-trust.json"
		r := p.Config.Runtime
		r.TrustFile = p.RuntimeTrust.Path
		r.Capacity.MemoryMiB, r.Capacity.DiskMiB = 2560, 12288
		q := r.QualificationReserve
		q.VCPUs, q.MemoryMiB, q.DiskMiB = 2, 2560, 12288
		h := &p.Config.ResourcePolicy.Host
		h.RuntimeBudgetBytes = 5 << 30
		h.SystemReserveBytes = (8 << 30) - h.HelperReserveBytes - h.NodeReserveBytes - h.RuntimeBudgetBytes
		tc.change(&p)
		err := ValidatePlan(sealFixture(p))
		if (err == nil) != tc.valid {
			t.Fatalf("%s: unexpected Go result %v", tc.name, err)
		}
		if err := enc.Encode([]any{tc.name, p.Config, p.Agent.SHA256, installedAgentPath(p), p.Snapshot.MemoryTotalBytes, err == nil}); err != nil {
			t.Fatal(err)
		}
	}
	const script = `
import json, sys
from pathlib import Path
sys.path.insert(0, str(Path('../../scripts/lab').resolve()))
import release_n_lab02_install_v4 as tool
for line in sys.stdin:
    name, cfg, sha, path, total, expected = json.loads(line)
    plan = dict(node=dict(artifact=dict(sha256=sha), installed_agent=path))
    try:
        tool.check_services(cfg, cfg['installer'], plan, dict(memory_total_bytes=total))
    except tool.Refused as exc:
        if expected:
            raise AssertionError(name) from exc
    else:
        if not expected:
            raise AssertionError(name)
`
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, python, "-I", "-B", "-W", "error", "-c", script)
	cmd.Stdin = &batch
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
