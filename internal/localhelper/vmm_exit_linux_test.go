//go:build linux

package localhelper

import (
	"context"
	"os"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// The class crosses the real helper socket to the node-side lookup client,
// which still returns an error (never "absent", never a status).
func TestRuntimeLookupCarriesVMMExitClass(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("RuntimeLookup authenticates a root helper peer")
	}
	quietVMMExitLog(t)
	socket := fakeUnixHelper(t, &runtimeHandler{manager: vmmExitRuntime{&hostruntime.VMMExitError{Class: hostruntime.VMMExitOOMAncestor}}})
	status, err := RuntimeLookup(context.Background(), socket, vmmExitOperation)
	if err == nil || status != nil || err.Error() != "helper probe rejected" {
		t.Fatal("exited runtime not refused", status, err)
	}
	if class, ok := hostruntime.VMMExitClassOf(err); !ok || class != hostruntime.VMMExitOOMAncestor {
		t.Fatal("class lost across the socket", class, ok)
	}
}
