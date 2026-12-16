package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/serviceinstall"
)

// Exercise the actual Python-to-Go protocol, including the independent inode
// observations. A mock verifier cannot detect dropped or renamed request fields.
func TestRecoveryPythonVerifier(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable")
	}
	verifier := filepath.Join(t.TempDir(), "release-plan-review")
	if output, err := exec.Command("go", "build", "-o", verifier, ".").CombinedOutput(); err != nil {
		t.Fatalf("build verifier: %v\n%s", err, output)
	}
	if err := os.Chmod(verifier, 0700); err != nil {
		t.Fatal(err)
	}

	p, r := reviewFixture(t)
	p = serviceinstall.SealPlan(p)
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "service-plan.json"), append(raw, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	r.Config = p.Config
	input, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	const script = `
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path.cwd().parent))
import release_n_lab02_install_v4 as review

directory, verifier = map(Path, sys.argv[1:3])
request = json.load(sys.stdin)
pins = request['pins']
policy = dict(file_sha256=review.build.sha_file(directory / 'service-plan.json'),
              plan_sha256=sys.argv[3], verifier_sha256=review.build.sha_file(verifier),
              server_ca_sha256=pins['server_ca_sha256'], node_ca_sha256=pins['node_ca_sha256'])
args = (directory, policy, verifier, pins, request['config'], request['snapshot'])
recovery = request['recovery']
review.check_service_plan(*args, recovery)
for field in ('state_inode', 'parent_inode'):
    try:
        review.check_service_plan(*args, {**recovery, field: recovery[field] + 10})
    except review.Refused as exc:
        if 'service plan differs from canonical Go plan' not in str(exc):
            raise
    else:
        raise AssertionError('accepted substituted ' + field)
`
	cmd := exec.Command(python, "-I", "-B", "-c", script, dir, verifier, p.Digest)
	cmd.Stdin = bytes.NewReader(input)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Python service plan review: %v\n%s", err, output)
	}
}

// Cross-check the offline Android projection against product boot identities.
// This only constructs a profile. No path on the proposed node is accessed.
func TestAndroidPythonProfile(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable")
	}
	const script = `
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path.cwd().parent))
import release_n_lab02_install_v4 as review

artifacts = {role: dict(path='/var/lib/shapebox/inputs/' + role, sha256=pin)
             for role, pin in dict(kernel=sys.argv[1], rootfs='1'*64, data_disk='2'*64,
                                   initrd='3'*64, **review.RUNTIME_PINS).items()}
plan = dict(node=dict(data_dir='/var/lib/shapebox'), artifacts=artifacts, restore=True,
            android=dict(cycles=2, candidate_manifest_sha256='b'*64, guest_profile_sha256=sys.argv[2]))
print(json.dumps(review.smoke_profile(plan)))
`
	cmd := exec.Command(python, "-I", "-B", "-c", script, hostruntime.AndroidKernelSHA256, hostruntime.AndroidGuestProfileSHA256())
	raw, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Python Android projection: %v\n%s", err, raw)
	}
	var p hostruntime.Profile
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&p); err != nil {
		t.Fatal(err)
	}
	shape := hostruntime.AndroidRuntimeShape()
	if p.RuntimeProfile == nil || *p.RuntimeProfile != shape || p.RuntimeProfileSHA256 != shape.SHA256() ||
		p.AndroidBoot == nil || p.AndroidBoot.GuestProfileSHA256 != hostruntime.AndroidGuestProfileSHA256() ||
		p.AndroidBoot.KernelSHA256 != hostruntime.AndroidKernelSHA256 || p.AndroidBoot.Version != 1 ||
		p.AndroidBoot.RootFSSHA256 != p.RootFS.SHA256 || p.AndroidBoot.DataDiskSHA256 != p.DataDisk.SHA256 ||
		p.PersistentNetworkMode != "" || !p.RestrictedNetwork || len(p.PreviewPorts) != 0 || p.Initrd == nil {
		t.Fatal("projected Android profile differs from product contract")
	}
}
