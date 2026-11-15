//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestRebootInventoryDiagnosticSocketRefusal(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires Linux root")
	}
	q, _ := inventoryFixture(t)
	relative := "fleet/" + q.Owners[0].OwnerOperationID + "/guest-exec/api.socket"
	name := filepath.Join(q.FleetProfile.Workspace, relative)
	if e := os.MkdirAll(filepath.Dir(name), 0700); e != nil {
		t.Fatal(e)
	}
	listener, e := net.Listen("unix", name)
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	_, e = InspectRecoveryInventory(context.Background(), q)
	var refusal *RecoveryInventoryRefusal
	if !errors.As(e, &refusal) || refusal.Reason != "unsafe_object" || refusal.Path != relative || !errors.Is(e, ErrRecoveryRequired) {
		t.Fatalf("unexpected refusal: %#v %v", refusal, e)
	}
	if _, e = os.Lstat(name); e != nil {
		t.Fatal("diagnostic changed socket", e)
	}
}
