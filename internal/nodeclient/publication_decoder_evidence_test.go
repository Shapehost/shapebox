package nodeclient_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/localhelper"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/nodeclient"
)

func TestPublicationDecoderEvidenceContract(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("Python 3 required for the decoder evidence comparison")
	}
	t.Run("portable", func(t *testing.T) { checkDecoderObserver(t, python, false) })
	t.Run("worker", func(t *testing.T) {
		if runtime.GOOS != "linux" {
			t.Skip("worker journals require Linux openat2")
		}
		checkDecoderObserver(t, python, true)
	})
}

func checkDecoderObserver(t *testing.T, python string, worker bool) {
	journal := filepath.Join(t.TempDir(), "journal")
	observe, finish := startDecoderObserver(t, python, journal)
	evidence, command, size, digest := nodeclient.DecoderEvidenceFixture(t, worker, observe)
	raw, err := json.Marshal(evidence["journal"])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(journal, raw, 0600); err != nil {
		t.Fatal(err)
	}
	finish()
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

// The fixture alone supplies both the review inputs and a copy of the
// worker journal. Only the three receipt frames use the observer protocol.
func startDecoderObserver(t *testing.T, python, journal string) (func(map[string]any, machines.Command, string, any) error, func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, python, "-IB", "-c", `
import base64, json, os, sys
sys.path.insert(0, os.getcwd())
from pathlib import Path
from unittest.mock import patch
import publication_decoder_observer as observer
from test_publication_decoder_observer import simulated_node

source = sys.stdin.buffer
setup = json.loads(source.readline())
pins = setup['pins']
pins['policy_json'] = base64.b64decode(pins['policy_json'], validate=True)
manifest = base64.b64decode(setup['review']['manifest'], validate=True)
memory = observer._memory
peaks = iter((33, 34, 35))
with simulated_node(pins) as (leaf, _, _, _):
    def sample(directory):
        (leaf / 'memory.peak').write_text(str(next(peaks) << 20) + '\n')
        return memory(directory)
    with patch.object(observer, '_memory', sample):
        peak = observer.supervise_decoder(
            pins=pins, command=setup['command'], release=setup['review']['release'],
            manifest=manifest, incoming=source, outgoing=sys.stdout.buffer,
            read_journal=lambda: json.loads(Path(sys.argv[1]).read_bytes()))
        if peak != 35 << 20:
            raise AssertionError('missing worker peak')
`, journal)
	cmd.Dir = "../../scripts/lab"
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	t.Cleanup(func() {
		if !waited {
			cancel()
			in.Close()
			_ = cmd.Wait()
			t.Log(stderr.String())
		}
	})
	enc := json.NewEncoder(in)
	observe := func(pins map[string]any, command machines.Command, boundary string, receipt any) error {
		frame := map[string]any{"boundary": boundary, "receipt": receipt}
		if boundary == "setup" {
			frame = map[string]any{"pins": pins, "command": command, "review": receipt}
			boundary = "ready"
		}
		if err := enc.Encode(frame); err != nil {
			return err
		}
		want := boundary + " " + command.SHA256() + "\n"
		got := make([]byte, len(want))
		if _, err := io.ReadFull(out, got); err != nil {
			return fmt.Errorf("observer %s: %w", boundary, err)
		}
		if string(got) != want {
			return fmt.Errorf("unexpected observer response at %s", boundary)
		}
		return nil
	}
	return observe, func() {
		if err := in.Close(); err != nil {
			t.Fatal(err)
		}
		extra, err := io.ReadAll(io.LimitReader(out, 1))
		if err != nil || len(extra) != 0 {
			t.Fatal("unexpected observer output", err)
		}
		err = cmd.Wait()
		waited = true
		if err != nil {
			t.Fatalf("observer: %v\n%s", err, stderr.String())
		}
	}
}
