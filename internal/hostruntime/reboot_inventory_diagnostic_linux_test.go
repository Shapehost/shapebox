//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRebootInventoryDiagnosticSocketRefusal(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires Linux root")
	}
	q, add := inventoryFixture(t)
	owner := strings.Repeat("a", 32)
	add(owner, owner, 65536)
	q.Owners = []RecoveryOwnerClaim{{owner, strings.Repeat("d", 32), strings.Repeat("e", 32)}}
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
	if !errors.As(e, &refusal) || refusal.Reason != "unknown_special_path" || refusal.Path != relative || !errors.Is(e, ErrRecoveryRequired) {
		t.Fatalf("unexpected refusal: %#v %v", refusal, e)
	}
	if _, e = os.Lstat(name); e != nil {
		t.Fatal("diagnostic changed socket", e)
	}
}
