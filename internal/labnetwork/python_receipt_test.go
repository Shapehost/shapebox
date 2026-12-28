package labnetwork

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Exercise the actual production Go JSON tags and signing implementation against
// the Python harness. A Python-only fabricated receipt previously hid a wire
// incompatibility until an installed workload reached its first observation.
func TestPythonWitnessReceiptInteroperability(t *testing.T) {
	python, e := exec.LookPath("python3")
	if e != nil {
		t.Skip("python3 required for harness wire interoperability")
	}
	run := strings.Repeat("a", 32)
	seq := uint64(141)
	size := 4096
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i)
	} // Public test vector, not a credential.
	requestPayload, e := DeterministicPayload(run, seq, "request", size)
	if e != nil {
		t.Fatal(e)
	}
	responsePayload, e := DeterministicPayload(run, seq, "response", size)
	if e != nil {
		t.Fatal(e)
	}
	q := ExchangeRequest{Version: 1, RunID: run, Sequence: seq, Payload: requestPayload, PayloadSHA256: digest(requestPayload)}
	r := ExchangeResponse{Version: 1, RunID: run, Sequence: seq, PayloadSHA256: q.PayloadSHA256, Response: responsePayload, ResponseSHA256: digest(responsePayload), CommittedAt: time.Date(2026, 11, 15, 12, 0, 0, 123456789, time.UTC)}
	r.MAC, e = responseMAC(q, r, secret)
	if e != nil {
		t.Fatal(e)
	}
	if e = ValidateResponse(q, r, secret); e != nil {
		t.Fatal(e)
	}
	progress := ClientProgress{Version: 1, RunID: run, Sequence: seq, Endpoint: "http://8.8.8.8/v1/exchange", PinnedIPv4: "8.8.8.8", PayloadBytes: size, VerifiedRequestPayloadBytes: seq * uint64(size), VerifiedResponsePayloadBytes: seq * uint64(size), DifferentFilesystems: true, AcknowledgedBytesPerLedger: 65536, Receipt: &r}
	raw, e := json.Marshal(progress)
	if e != nil {
		t.Fatal(e)
	}
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("test source unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, python, "-c", `
import copy,json,sys
from checkpoint_network_fixture import validate_progress
p=json.load(sys.stdin)
args=dict(run_id='a'*32,endpoint='http://8.8.8.8',secret=bytes(range(32)))
result=validate_progress(p,**args)
assert result['sequence']==141 and result['mac']==p['receipt']['mac']
assert 'response' not in result and 'secret' not in result
for field,value in [('version',2),('run_id','b'*32),('sequence',142),('payload_sha256','0'*64),('response_sha256','0'*64),('response',''),('committed_at','2026-11-15T12:00:00+02:00'),('mac','0'*64)]:
    bad=copy.deepcopy(p);bad['receipt'][field]=value
    try: validate_progress(bad,**args)
    except (RuntimeError,ValueError): pass
    else: raise AssertionError('corrupted receipt accepted: '+field)
legacy=copy.deepcopy(p)
legacy['receipt']={key: p['receipt'][wire] for key,wire in [('Version','version'),('RunID','run_id'),('Sequence','sequence'),('PayloadSHA256','payload_sha256'),('Response','response'),('ResponseSHA256','response_sha256'),('CommittedAt','committed_at'),('MAC','mac')]}
try: validate_progress(legacy,**args)
except RuntimeError: pass
else: raise AssertionError('non-wire uppercase aliases accepted')
args['secret']=bytes([255])*32
try: validate_progress(p,**args)
except RuntimeError: pass
else: raise AssertionError('wrong key accepted')

# Feed that same production Go wire receipt into the completed-run terminal
# adapter. The remaining report is an explicit test fixture, never acceptance.
from checkpoint_network_terminal import terminal_client
from test_network_endpoint_rotation import completed_fixture,evidence
report=completed_fixture()
client=report['linux_product_candidate']['checkpoint_network']['cycles'][-1]['after']
client['receipt']=p['receipt'];client['sequence']=p['sequence']
proof=terminal_client(*evidence(report))
assert proof['run_id']==p['run_id'] and proof['last_acknowledged_sequence']==141
for field in ('passed','cleanup_verified'):
    bad=copy.deepcopy(report);bad[field]=False
    try: terminal_client(*evidence(bad))
    except ValueError: pass
    else: raise AssertionError('failed report granted terminal proof')
bad=copy.deepcopy(report)
bad['linux_product_candidate']['checkpoint_network']['cycles'][-1]['after']['receipt']=legacy['receipt']
try: terminal_client(*evidence(bad))
except ValueError: pass
else: raise AssertionError('uppercase terminal receipt accepted')
`)
	cmd.Dir = filepath.Join(filepath.Dir(source), "..", "..", "scripts", "lab")
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	cmd.Stdin = bytes.NewReader(raw)
	if output, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("Go/Python receipt contract failed: %v\n%s", e, output)
	}
}

// Exercise the ledger writer on loopback. The Python reader must accept the
// actual deltas, including a change in sequence width and a skipped sample.
func TestPythonWitnessLedgerGrowth(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 required for ledger interoperability")
	}
	c := clientTestConfig(t)
	c.MaxRequests = 11
	c.PayloadBytes = 32768
	server := httptest.NewServer(clientTestWitness(t, c))
	defer server.Close()
	c.Endpoint = server.URL
	progress, err := RunClient(t.Context(), c)
	if err != nil || !progress.Completed || progress.Sequence != c.MaxRequests {
		t.Fatal("incomplete ledger", err)
	}
	root, err := os.ReadFile(c.RootLedger)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(c.DataLedger)
	if err != nil || !bytes.Equal(root, data) || uint64(len(root)) != progress.AcknowledgedBytesPerLedger {
		t.Fatal("ledger mismatch", err)
	}
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("test source unavailable")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, python, "-B", "-c", `
import json, sys
from checkpoint_network_cycle_evidence import check_ledger_growth
from checkpoint_network_fixture import WITNESS_PAYLOAD_BYTES, canonical_utc
if not canonical_utc(sys.argv[1]):
    raise ValueError('invalid process start')
rows = sys.stdin.buffer.readlines()
if len(rows) != 11:
    raise ValueError('wrong ledger length')
for previous, raw in enumerate(rows):
    receipt = json.loads(raw)
    if receipt['payload_bytes'] != WITNESS_PAYLOAD_BYTES or not canonical_utc(receipt['committed_at']):
        raise ValueError('witness ledger differs from checkpoint profile')
    check_ledger_growth(receipt, previous, len(raw))
    for delta in (-1, 1):
        try:
            check_ledger_growth(receipt, previous, len(raw) + delta)
        except ValueError:
            continue
        raise ValueError('accepted wrong row length')
check_ledger_growth(json.loads(rows[-1]), 8, sum(map(len, rows[8:])))
`, progress.ProcessStartedAt.Format(time.RFC3339Nano))
	cmd.Dir = filepath.Join(filepath.Dir(source), "..", "..", "scripts", "lab")
	cmd.Stdin = bytes.NewReader(root)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ledger interoperability: %v\n%s", err, output)
	}
}
