package hostruntime

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Check the offline reviewer's accepted document against the helper's strict
// decoder and portable checks. LoadProfile additionally requires a live host's
// protected workspace and real binaries, which are outside this review.
func TestReleaseNSmokeProfile(t *testing.T) {
	python := os.Getenv("SHAPEBOX_TEST_PYTHON")
	if python == "" {
		t.Skip("set SHAPEBOX_TEST_PYTHON to an absolute Python 3.12 executable")
	}
	if !filepath.IsAbs(python) {
		t.Fatal("absolute Python executable required")
	}
	const script = `
import json, sys
from pathlib import Path
sys.path.insert(0, str(Path('../../scripts/lab').resolve()))
import release_n_lab02_install_v4 as tool
pins = {role: dict(path=tool.DATA + '/inputs/' + role, sha256=tool.RUNTIME_PINS.get(role, tool.digest(role.encode())))
        for role in tool.ARTIFACTS | {'initrd'}}
plan = dict(node=dict(data_dir=tool.DATA), artifacts=pins)
profile = tool.smoke_profile(plan)
profile['qualification_allow_probe_retry'] = True
tool.check_smoke_profile(profile, plan, dict.fromkeys(pins, 1))
json.dump(profile, sys.stdout)
`
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, python, "-I", "-B", "-W", "error", "-c", script)
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	raw, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	var p Profile
	if err := decode(raw, &p); err != nil {
		t.Fatal(err)
	}
	if p.CgroupRoot != DelegatedCgroupRoot || !validCgroupProfile(p) || p.RuntimeProfile == nil || !validRuntimeProfile(p.RuntimeProfile, p.RuntimeProfileSHA256) {
		t.Fatal("invalid desktop runtime identity")
	}
	limits := FleetLimits{UIDBase: 200000, GIDBase: 200000, VCPUs: 2, MemoryMiB: 2560, DiskMiB: 12288}
	reserve := QualificationReserve{VCPUs: 2, MemoryMiB: 2560, DiskMiB: 12288}
	if !qualificationConfigurationFits(p, limits, reserve, 4) {
		t.Fatal("desktop qualification does not fit")
	}
	if p.Firecracker.SHA256 != firecrackerSHA || p.Jailer.SHA256 != jailerSHA || p.Initrd == nil || !p.QualificationAllowProbeRetry {
		t.Fatal("wrong restore or runtime pins")
	}
	// Exercise the file-based budget validators on the same tiny fixture
	// sizes used above. Never follow target paths from an offline profile.
	dir := t.TempDir()
	for _, a := range []*Artifact{&p.Firecracker, &p.Jailer, &p.Kernel, &p.RootFS, &p.DataDisk, p.Initrd} {
		a.Path = filepath.Join(dir, filepath.Base(a.Path))
		if err := os.WriteFile(a.Path, []byte{1}, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := validateDiskArtifactBudget(p, os.Stat); err != nil {
		t.Fatal(err)
	}
	if err := qualificationArtifactsFit(p, reserve.DiskMiB); err != nil {
		t.Fatal(err)
	}
	for _, a := range profileArtifacts(p) {
		limit := int64(512 << 20)
		if a == p.RootFS || a == p.DataDisk {
			limit = p.RuntimeShape().DiskMiB << 20
		}
		if artifactLimit(p, a) != limit {
			t.Fatalf("artifact limit changed for %s", a.Path)
		}
	}
}
