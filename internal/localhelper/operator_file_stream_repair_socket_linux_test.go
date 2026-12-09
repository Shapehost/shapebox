//go:build linux

package localhelper

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/guestfilestream"
)

// This test needs the Linux-only operator socket fixtures (refusingRecovery,
// operatorSocketDir, unixHTTP), so it lives apart from the portable route
// tests in operator_file_stream_repair_test.go (TST-138).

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
