package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Use real capture and approval files and the actual Go executable. Only the
// preceding release review is stubbed here, with synthetic expected artifacts.
func TestPythonReceiptReview(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable")
	}
	dir := t.TempDir()
	verifier := filepath.Join(dir, "verifier")
	if output, err := exec.Command("go", "build", "-o", verifier, ".").CombinedOutput(); err != nil {
		t.Fatalf("build verifier: %v\n%s", err, output)
	}
	if err := os.Chmod(verifier, 0700); err != nil {
		t.Fatal(err)
	}
	const script = `
import sys,json
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace
sys.path.insert(0,str(Path.cwd().parent))
import android_qualification_review as tool
data=json.load(sys.stdin)
expected=data['expected']
verifier=Path(sys.argv[1])
fixture=verifier.parent/'fixture'
fixture.mkdir(mode=0o700)
def write(path,doc):
    path.write_text(json.dumps(doc))
    path.chmod(0o600)
    return tool.v4.build.sha_file(path)
target=dict(machine_id_hash=expected['machine'],boot_id=expected['boot'],
            filesystem_uuid=expected['filesystem'],data_device=expected['device'])
artifacts=expected['artifacts']
helper=artifacts.pop('helper')
del artifacts['architecture']
plan=dict(review_sha256='1'*64,restore=True,android=dict(cycles=2),service_plan={},
          node=dict(expected_node_id=expected['node'],artifact=dict(sha256=helper)),
          artifacts={k:dict(sha256=v) for k,v in artifacts.items()})
capture=verifier.parent/'capture.json'
args=SimpleNamespace(fixture=fixture,approval_sha256=write(fixture/'approval.json',dict(target=target)),
                     replay_sha256=plan['review_sha256'],capture=capture,capture_sha256=write(capture,data['capture']),
                     receipt_verifier=verifier,receipt_verifier_sha256=tool.v4.build.sha_file(verifier),
                     start_us=expected['from'],end_us=expected['until'])
with patch.object(tool.v4,'review',return_value=plan):
    result=tool.review(args,None)
    if result['applicable'] or result['initrd_sha256']!=artifacts['initrd']:
        raise AssertionError('unexpected review')
    plan['artifacts']['initrd']['sha256']='2'*64
    try:
        tool.review(args,None)
    except tool.Refused:
        pass
    else:
        raise AssertionError('changed initrd accepted')
`
	cmd := exec.Command(python, "-IB", "-c", script, verifier)
	cmd.Stdin = bytes.NewReader(payload(t, fixture(t)))
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("receipt protocol: %v\n%s", err, output)
	}
}
