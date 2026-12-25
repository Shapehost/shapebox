package nodeclient_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os/exec"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/localhelper"
	"github.com/shapehost/shapebox/internal/nodeclient"
)

func TestPublicationDecoderEvidenceContract(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("Python 3 required for the decoder evidence comparison")
	}
	evidence, command, size, digest := nodeclient.DecoderEvidenceFixture(t)
	evidence["write"] = localhelper.RuntimePublicationRestoreWriteAck{CommandSHA256: command, Role: "root", Index: 0, Bytes: size, SHA256: digest}
	input, err := json.Marshal(evidence)
	if err != nil {
		t.Fatal(err)
	}
	// Use simulated service telemetry and a projected acknowledgement. Pass canonical byte arrays intact
	// through JSON instead of rebuilding the Go manifest or policy in Python.
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, python, "-IB", "-c", `
import base64, json, os, sys
sys.path.insert(0, os.getcwd())
from copy import deepcopy
from test_publication_decoder_observer import measured
from publication_decoder_evidence import compare_decoder
from test_publication_decoder_evidence import fixture

case = json.load(sys.stdin)
pins = case['pins']
case['manifest'] = base64.b64decode(case['manifest'], validate=True)
pins['policy_json'] = base64.b64decode(pins['policy_json'], validate=True)
samples = fixture()['samples']
for sample, field in zip(samples, ('status', 'ack', 'status')):
    for key in ('node_id', 'node_generation_sha256', 'node_executable_sha256',
                'resource_policy_sha256', 'command_sha256'):
        sample[key] = pins[key]
    sample['operation_id'] = case['command']['operation_id']
    sample[field] = case.pop(sample['boundary'])
case['samples'] = samples
if compare_decoder(**case) != samples[-1]['memory.peak']:
    raise AssertionError('missing decoder peak')
if measured(deepcopy(case)) != samples[-1]['memory.peak']:
    raise AssertionError('missing observed decoder peak')
samples[1]['ack']['bytes'] -= 1
try:
    compare_decoder(**case)
except ValueError as exc:
    if str(exc) != 'gzip write acknowledgement':
        raise
else:
    raise AssertionError('partial helper write accepted')
`)
	cmd.Dir = "../../scripts/lab"
	cmd.Stdin = bytes.NewReader(input)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("decoder evidence comparison: %v\n%s", err, output)
	}
}
