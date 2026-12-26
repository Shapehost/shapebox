package nodeclient_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/decoderobserver"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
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
	t.Run("portable_lost_seal", func(t *testing.T) {
		observe, finish := startDecoderObserver(t, python, "terminal journal", nil, "")
		nodeclient.DecoderEvidenceFixture(t, false, finish, observe, nil)
	})
	t.Run("worker", func(t *testing.T) {
		if runtime.GOOS != "linux" {
			t.Skip("worker journals require Linux openat2")
		}
		checkDecoderObserver(t, python, true)
	})
	for _, name := range []string{"worker_unix", "worker_unix_missing_index", "worker_unix_bad_reply", "worker_unix_bad_seal"} {
		t.Run(name, func(t *testing.T) {
			if runtime.GOOS != "linux" || os.Geteuid() != 0 {
				t.Skip("helper peer verification requires the root Linux test container")
			}
			checkDecoderSocket(t, python, name)
		})
	}
	t.Run("lost_seal", func(t *testing.T) {
		if runtime.GOOS != "linux" {
			t.Skip("worker journals require Linux openat2")
		}
		observe, finish := startDecoderObserver(t, python, "terminal journal", nil, "")
		nodeclient.DecoderEvidenceFixture(t, true, finish, observe, nil)
	})
}

// Copy accepted bytes into the pair harness for its independent Seal check.
// The acknowledgement comes exclusively from the Unix writer.
type decoderSocketWriter struct {
	writer *localhelper.PublicationRestoreWriter
	disk   io.WriterAt
	wire   *nodeclient.DecoderWire
	root   *localhelper.RuntimePublicationRestoreWriteAck
}

func (w decoderSocketWriter) WriteAt(p []byte, off int64) (int, error) {
	n, err := w.writer.WriteAt(p, off)
	if err != nil || n != len(p) {
		return n, err
	}
	return w.disk.WriteAt(p, off)
}
func (w decoderSocketWriter) WriteAtWithAck(p []byte, off int64) (int, localhelper.RuntimePublicationRestoreWriteAck, error) {
	n, ack, err := w.writer.WriteAtWithAck(p, off)
	w.wire.WriteErr = err
	*w.root = ack
	if err != nil || n != len(p) {
		return n, ack, err
	}
	n, err = w.disk.WriteAt(p, off)
	return n, ack, err
}

func checkDecoderSocket(t *testing.T, python string, mode string) {
	omitIndex := mode == "worker_unix_missing_index"
	badReply := ""
	switch mode {
	case "worker_unix_bad_reply":
		badReply = "write"
	case "worker_unix_bad_seal":
		badReply = "seal"
	}
	t.Helper()
	socket, verify := decoderSocket(t, omitIndex)
	expectedError := ""
	if badReply == "seal" {
		expectedError = "extra decoder receipt"
	} else if omitIndex || badReply != "" {
		expectedError = "incomplete or oversized receipt"
	}
	wire := new(nodeclient.DecoderWire)
	observe, finish := startDecoderObserver(t, python, expectedError, wire, badReply)
	var root localhelper.RuntimePublicationRestoreWriteAck
	wire.Writer = func(ctx context.Context, cmd machines.Command, role string, refresh func(context.Context) (executiongrant.Grant, error), disk io.WriterAt) (io.WriterAt, error) {
		w, err := localhelper.NewPublicationRestoreWriter(ctx, socket, cmd, role, refresh)
		if err != nil {
			return nil, err
		}
		return decoderSocketWriter{w, disk, wire, &root}, nil
	}
	evidence, _, _, _ := nodeclient.DecoderEvidenceFixture(t, true, nil, observe, wire)
	finish()
	verify()
	if (wire.ObservationErr != nil) != (omitIndex || badReply != "") {
		t.Fatal("unexpected observation result", wire.ObservationErr)
	}
	if omitIndex {
		if wire.WriteErr == nil || wire.WriteErr.Error() != "publication restore acknowledgement differs" || root != (localhelper.RuntimePublicationRestoreWriteAck{}) || evidence != nil {
			t.Fatal("missing index did not stop the import")
		}
		return
	}
	if evidence == nil || wire.WriteErr != nil {
		t.Fatal("missing prepared import", wire.WriteErr)
	}
	if badReply != "" {
		return
	}
	evidence["write"] = root
	compareDecoder(t, python, evidence)
}

func checkDecoderObserver(t *testing.T, python string, worker bool) {
	observe, finish := startDecoderObserver(t, python, "", nil, "")
	evidence, command, size, digest := nodeclient.DecoderEvidenceFixture(t, worker, nil, observe, nil)
	finish()
	evidence["write"] = localhelper.RuntimePublicationRestoreWriteAck{CommandSHA256: command, Role: "root", Index: 0, Bytes: size, SHA256: digest}
	compareDecoder(t, python, evidence)
}

func compareDecoder(t *testing.T, python string, evidence map[string]any) {
	t.Helper()
	input, err := json.Marshal(evidence)
	if err != nil {
		t.Fatal(err)
	}
	// Use simulated service telemetry. Pass canonical byte arrays intact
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

// The fixture supplies the review inputs and state directory during setup.
// The observer reads the terminal journal independently after receipt EOF.
func startDecoderObserver(t *testing.T, python string, expectedError string, wire *nodeclient.DecoderWire, badReply string) (func(map[string]any, machines.Command, string, any) error, func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, python, "-IB", "-c", `
import base64, json, os, sys
sys.path.insert(0, os.getcwd())
from publication_decoder_journal import journal_reader
from unittest.mock import patch
import publication_decoder_observer as observer
from test_publication_decoder_observer import simulated_node

source = sys.stdin.buffer
setup = json.loads(source.readline())
pins = setup['pins']
pins['policy_json'] = base64.b64decode(pins['policy_json'], validate=True)
manifest = base64.b64decode(setup['review']['manifest'], validate=True)
class Replies:
    def write(self, line):
        target = setup['bad_reply'].encode('ascii')
        if target and line.startswith(target + b' '):
            line = target + b' ' + b'0' * 64 + b'\n'
        return sys.stdout.buffer.write(line)
    def flush(self):
        sys.stdout.buffer.flush()

memory = observer._memory
peaks = iter((32, 33, 34, 35, 35))
with simulated_node(pins) as (leaf, _, _, _):
    def sample(directory):
        (leaf / 'memory.peak').write_text(str(next(peaks) << 20) + '\n')
        return memory(directory)
    with patch.object(observer, '_memory', sample), journal_reader(
            setup['review']['state_dir'], os.getuid(), setup['command']['operation_id']) as read_journal:
        try:
            peak = observer.supervise_decoder(
                pins=pins, command=setup['command'], release=setup['review']['release'],
                manifest=manifest, incoming=source, outgoing=Replies(),
                read_journal=read_journal)
        except ValueError as exc:
            if not setup['expected_error'] or str(exc) != setup['expected_error']:
                raise
        else:
            if setup['expected_error']:
                raise AssertionError('peak accepted without a prepared journal')
            if peak != 35 << 20:
                raise AssertionError('missing worker peak')
`)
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
	var session *decoderobserver.Session
	observe := func(pins map[string]any, command machines.Command, boundary string, receipt any) error {
		switch boundary {
		case "setup":
			// Only the fixture bootstraps the Python harness on the same pipe.
			// The session itself has no API for sending review inputs.
			frame := map[string]any{"pins": pins, "command": command, "review": receipt, "expected_error": expectedError, "bad_reply": badReply}
			if err := json.NewEncoder(in).Encode(frame); err != nil {
				return err
			}
			deadline, _ := ctx.Deadline()
			manifest := receipt.(map[string]any)["manifest"].([]byte)
			session, err = decoderobserver.Open(out.(decoderobserver.Reader), in.(decoderobserver.Writer), deadline, command, manifest, "root", 0)
			if err == nil && wire != nil {
				wire.Wrap = session.Wrap
			}
			return err
		case "begin":
			return session.Begin(receipt.(hostruntime.PublicationImportStatus))
		case "write":
			if ack, ok := receipt.(localhelper.RuntimePublicationRestoreWriteAck); ok {
				return session.Write(ack)
			}
			// Portable and non-root fixtures project the helper response.
			fields := receipt.(map[string]any)
			return session.Write(localhelper.RuntimePublicationRestoreWriteAck{CommandSHA256: fields["command_sha256"].(string), Role: fields["role"].(string), Index: int64(fields["index"].(int)), Bytes: int64(fields["bytes"].(int)), SHA256: fields["sha256"].(string)})
		case "seal":
			return session.Seal(receipt.(hostruntime.PublicationImportStatus))
		default:
			return fmt.Errorf("unexpected decoder boundary %q", boundary)
		}
	}
	return observe, func() {
		if wire == nil {
			if err := in.Close(); err != nil {
				t.Fatal(err)
			}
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
