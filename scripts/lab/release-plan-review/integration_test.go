package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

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
