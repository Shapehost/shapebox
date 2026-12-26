package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Exercise the Python capture checks and actual Go verifier with synthetic
// artifacts. Stub the database response and preceding release review.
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
import android_qualification_capture as collector
data=json.load(sys.stdin)
expected=data['expected']
verifier=Path(sys.argv[1])
fixture=verifier.parent/'fixture'
fixture.mkdir(mode=0o700,exist_ok=True)
def write(path,doc):
    path.write_text(json.dumps(doc))
    path.chmod(0o600)
    return tool.v4.build.sha_file(path)
target=dict(machine_id_hash=expected['machine'],boot_id=expected['boot'],
            filesystem_uuid=expected['filesystem'],data_device=expected['device'])
artifacts=expected['artifacts']
helper=artifacts.pop('helper')
del artifacts['architecture']
snapshot=fixture/'preflight-snapshot.json'
resources=expected.get('resources')
host=dict(kernel=expected['host_kernel_release'])
services={}
if resources:
    host['memory_total_bytes']=resources['host_total_bytes']
    services=dict(resource_envelope=True,resource_policy=resources['policy'],
                  runtime=dict(capacity=resources['fleet'],qualification_reserve=resources['qualification_reserve']))
preflight=dict(snapshot_sha256=write(snapshot,host))
plan=dict(preflight=preflight,review_sha256='1'*64,restore=True,service_plan={},
          android=dict(cycles=2, candidate_manifest_sha256='b'*64, guest_profile_sha256=expected['profile']['android_boot']['guest_profile_sha256']),
          node=dict(expected_node_id=expected['node'],artifact=dict(sha256=helper),data_dir=tool.v4.DATA),
          artifacts={k:dict(sha256=v,path=tool.v4.DATA+'/inputs/'+k) for k,v in artifacts.items()})
profile=tool.v4.smoke_profile(plan)
plan['service_inputs']=dict(smoke_profile_sha256=write(fixture/'smoke-profile.json',profile),
                            services_sha256=write(fixture/'services.json',services))
# Feed the Go fixture through the real collector checks before review.
raw=(json.dumps(data['capture'])+'\n').encode()
cfg=dict(node=expected['node'],schema='public',socket='/unused',port=5432,database='db',user='reader')
with patch.object(collector.subprocess,'run',return_value=SimpleNamespace(stdout=raw,returncode=0)):
    captured=collector.read_row('/unused/psql',cfg)
capture=verifier.parent/'capture.json'
capture.write_bytes(captured)
capture.chmod(0o600)
args=SimpleNamespace(fixture=fixture,approval_sha256=write(fixture/'approval.json',dict(target=target)),
                     replay_sha256=plan['review_sha256'],capture=capture,capture_sha256=tool.v4.build.sha_file(capture),
                     receipt_verifier=verifier,receipt_verifier_sha256=tool.v4.build.sha_file(verifier),
                     start_us=expected['from'],end_us=expected['until'])
with patch.object(tool.v4,'review',return_value=plan):
    result=tool.review(args,None)
    if result['applicable'] or result['initrd_sha256']!=artifacts['initrd']:
        raise AssertionError('unexpected review')
    # A different approved preflight on its own cannot change the
    # host kernel in the captured generation.
    preflight['snapshot_sha256']=write(snapshot,dict(host,kernel='6.8.0-156-generic'))
    try:
        tool.review(args,None)
    except tool.Refused:
        pass
    else:
        raise AssertionError('foreign host kernel accepted')
    preflight['snapshot_sha256']=write(snapshot,host)
    if resources:
        preflight['snapshot_sha256']=write(snapshot,dict(host,memory_total_bytes=host['memory_total_bytes']+1))
        try:
            tool.review(args,None)
        except tool.Refused:
            pass
        else:
            raise AssertionError('foreign host memory accepted')
        preflight['snapshot_sha256']=write(snapshot,host)
        plan['service_inputs']['services_sha256']=write(fixture/'services.json',dict(services,resource_envelope=False))
        try:
            tool.review(args,None)
        except tool.Refused:
            pass
        else:
            raise AssertionError('unexpected envelope accepted')
        plan['service_inputs']['services_sha256']=write(fixture/'services.json',services)
    # Explicit false and absence have the same Go encoding.
    pin=plan['service_inputs']
    for retry in (False, True):
        profile['qualification_allow_probe_retry']=retry
        pin['smoke_profile_sha256']=write(fixture/'smoke-profile.json',profile)
        try:
            tool.review(args,None)
        except tool.Refused:
            if not retry:
                raise
        else:
            if retry:
                raise AssertionError('changed retry flag accepted')
    del profile['qualification_allow_probe_retry']
    pin['smoke_profile_sha256']=write(fixture/'smoke-profile.json',profile)
    plan['artifacts']['initrd']['sha256']='2'*64
    try:
        tool.review(args,None)
    except tool.Refused:
        pass
    else:
        raise AssertionError('changed initrd accepted')
`
	for _, in := range []request{fixture(t), resourceFixture(t)} {
		cmd := exec.Command(python, "-IB", "-c", script, verifier)
		cmd.Stdin = bytes.NewReader(payload(t, in))
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("receipt protocol: %v\n%s", err, output)
		}
	}
}
