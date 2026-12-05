package localhelper

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ccycv/agents-cloud/internal/guestfilestream"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

type fakeFileStreamRepair struct {
	calls  int
	report guestfilestream.RepairReport
	err    error
}

func (f *fakeFileStreamRepair) FileStreamRepair(context.Context, hostruntime.FileStreamRepairRequest) (guestfilestream.RepairReport, error) {
	f.calls++
	return f.report, f.err
}

func repairBody(kind, entry string) string {
	return `{"operation_id":"` + strings.Repeat("a", 32) + `","command_sha256":"` + strings.Repeat("b", 64) + `","repair":{"version":1,"repair_id":"` + strings.Repeat("7", 32) + `","target":{"transfer_id":"` + strings.Repeat("1", 32) + `","entry":` + entry + `,"kind":"` + kind + `"},"dry_run":true}}`
}

func TestOperatorFileStreamRepairStrictInput(t *testing.T) {
	valid := repairBody(guestfilestream.JournalUnknownEntry, `"stray"`)
	for _, tc := range []struct {
		name, method, path, media, body string
		status, calls                   int
	}{
		{"valid", "POST", OperatorFileStreamRepairPath, "application/json", valid, 200, 1},
		{"diagnosis", "POST", OperatorFileStreamRepairPath, "application/json", `{"operation_id":"` + strings.Repeat("a", 32) + `","command_sha256":"` + strings.Repeat("b", 64) + `","repair":{"version":1}}`, 200, 1},
		{"get", "GET", OperatorFileStreamRepairPath, "application/json", valid, 400, 0},
		{"query", "POST", OperatorFileStreamRepairPath + "?x=1", "application/json", valid, 400, 0},
		{"media", "POST", OperatorFileStreamRepairPath, "text/plain", valid, 400, 0},
		{"unknown field", "POST", OperatorFileStreamRepairPath, "application/json", strings.TrimSuffix(valid, "}") + `,"x":1}`, 400, 0},
		{"trailing", "POST", OperatorFileStreamRepairPath, "application/json", valid + `{}`, 400, 0},
		{"held kind", "POST", OperatorFileStreamRepairPath, "application/json", repairBody(guestfilestream.JournalHeldPending, `"stray"`), 400, 0},
		{"damaged kind", "POST", OperatorFileStreamRepairPath, "application/json", repairBody(guestfilestream.JournalDamaged, `""`), 400, 0},
		{"traversal", "POST", OperatorFileStreamRepairPath, "application/json", repairBody(guestfilestream.JournalUnknownEntry, `"../intent.json"`), 400, 0},
		{"slash", "POST", OperatorFileStreamRepairPath, "application/json", repairBody(guestfilestream.JournalUnknownEntry, `"a/b"`), 400, 0},
		{"nul", "POST", OperatorFileStreamRepairPath, "application/json", repairBody(guestfilestream.JournalUnknownEntry, `"a\u0000b"`), 400, 0},
		{"oversized", "POST", OperatorFileStreamRepairPath, "application/json", repairBody(guestfilestream.JournalUnknownEntry, `"`+strings.Repeat("x", 5000)+`"`), 400, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeFileStreamRepair{report: guestfilestream.RepairReport{Version: 1}}
			if tc.name == "valid" {
				fake.report.Refusal = guestfilestream.RepairMismatch
			}
			request := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			request.Header.Set("Content-Type", tc.media)
			response := httptest.NewRecorder()
			serveOperatorFileStreamRepair(response, request, fake)
			if response.Code != tc.status || fake.calls != tc.calls {
				t.Fatalf("status %d calls %d: %s", response.Code, fake.calls, response.Body.String())
			}
			if tc.status == 200 {
				var got guestfilestream.RepairReport
				if json.Unmarshal(response.Body.Bytes(), &got) != nil || got.Version != 1 {
					t.Fatal("report", response.Body.String())
				}
			}
		})
	}
}

func TestOperatorFileStreamRepairRuntimeFailures(t *testing.T) {
	body := repairBody(guestfilestream.JournalUnknownEntry, `"stray"`)
	for _, tc := range []struct {
		name   string
		fake   operatorFileStreamRepairRuntime
		status int
	}{
		{"no runtime", nil, 400},
		{"refused", &fakeFileStreamRepair{err: errors.New("guest secret detail")}, 409},
		// A dry run that claims a move it never recorded is not passed on.
		{"unbound", &fakeFileStreamRepair{report: guestfilestream.RepairReport{Version: 1, Applied: true}}, 500},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest("POST", OperatorFileStreamRepairPath, strings.NewReader(body))
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			serveOperatorFileStreamRepair(response, request, tc.fake)
			if response.Code != tc.status || strings.Contains(response.Body.String(), "secret") {
				t.Fatalf("status %d: %s", response.Code, response.Body.String())
			}
		})
	}
}

// recoveryAndRepair is a runtime with both operator calls.
type recoveryAndRepair struct {
	refusingRecovery
	fakeFileStreamRepair
}

// The operator socket dispatches the repair route to the runtime's repair,
// never to runtime recovery, and a runtime without repair answers 400.
func TestOperatorSocketDispatchesFileStreamRepair(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root socket ownership")
	}
	for _, withRepair := range []bool{true, false} {
		config := Config{SocketPath: filepath.Join(operatorSocketDir(t), "helper.sock")}
		both := &recoveryAndRepair{fakeFileStreamRepair: fakeFileStreamRepair{report: guestfilestream.RepairReport{Version: 1, Refusal: guestfilestream.RepairNotFound}}}
		var runtime operatorRecoveryRuntime = &both.refusingRecovery
		if withRepair {
			runtime = both
		}
		stop, e := startOperatorRecovery(context.Background(), config, runtime, func() (func(), bool) { return func() {}, true })
		if e != nil {
			t.Fatal(e)
		}
		response, e := unixHTTP(OperatorRecoverySocket(config)).Post("http://helper"+OperatorFileStreamRepairPath, "application/json", strings.NewReader(repairBody(guestfilestream.JournalUnknownEntry, `"stray"`)))
		stop()
		if e != nil {
			t.Fatal(e)
		}
		response.Body.Close()
		want, calls := 400, 0
		if withRepair {
			want, calls = 200, 1
		}
		if response.StatusCode != want || both.fakeFileStreamRepair.calls != calls || both.refusingRecovery.calls != 0 {
			t.Fatal("dispatch", withRepair, response.StatusCode, both.fakeFileStreamRepair.calls, both.refusingRecovery.calls)
		}
	}
}
