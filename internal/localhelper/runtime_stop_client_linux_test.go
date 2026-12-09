//go:build linux

package localhelper

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

func TestAuthorizedStopClientRejectsDifferentStructuredStopEvidence(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("client requires root helper peer")
	}
	command := machines.Command{OperationID: strings.Repeat("a", 32)}
	stopID := strings.Repeat("d", 32)
	now := time.Now().UTC()
	base := hostruntime.PersistentStatus{Version: 1, Scope: "persistent_linux_runtime", NetworkMode: "isolated_no_nic", OperationID: command.OperationID, CommandSHA256: command.SHA256(), ProfileSHA256: strings.Repeat("b", 64), State: "stopped", StartedAt: now.Add(-time.Minute), StoppedAt: &now}
	for _, matching := range []bool{false, true} {
		identity := strings.Repeat("e", 32)
		if matching {
			identity = stopID
		}
		receipt := stopEvidenceFixture(base, identity)
		if !receipt.ValidObservation() {
			t.Fatal("invalid fixture")
		}
		socket := fakeUnixHelper(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(receipt) }))
		_, e := RuntimeAuthorizedStop(context.Background(), socket, RuntimeStopRequest{Command: command, StopOperationID: stopID})
		if matching && e != nil {
			t.Fatal("matching evidence rejected", e)
		}
		if !matching && e == nil {
			t.Fatal("mismatched stop accepted")
		}
	}
}
