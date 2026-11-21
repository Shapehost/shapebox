//go:build linux

package hostruntime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRebootInventoryJailerPIDContext(t *testing.T) {
	q, add := inventoryFixture(t)
	owner := strings.Repeat("a", 32)
	add(owner, owner, 65536)
	q.Owners = []RecoveryOwnerClaim{{owner, strings.Repeat("d", 32), strings.Repeat("e", 32)}}
	rel := "fleet/" + owner + "/persistent-disks/" + owner + "/jails/firecracker/" + owner + "/root/firecracker.pid"
	name := filepath.Join(q.FleetProfile.Workspace, rel)
	write := func(raw string) {
		t.Helper()
		if e := os.WriteFile(name, []byte(raw), 0600); e != nil {
			t.Fatal(e)
		}
	}
	write("2000000101")
	graph, e := InspectRecoveryInventory(context.Background(), q)
	if e != nil {
		t.Fatal(e)
	}
	found := false
	for _, n := range graph.Nodes {
		if n.Path == rel {
			found = n.Kind == "ownership" && n.UID == 0 && n.Mode == 0600
		}
	}
	if !found {
		t.Fatal("missing protected PID context")
	}
	for _, raw := range []string{"2000000102", "02000000101", "2000000101\n", "+2000000101", "0", "2147483648", "12345678901", ""} {
		t.Run("reject_"+strings.ReplaceAll(raw, "\n", "LF"), func(t *testing.T) {
			write(raw)
			if _, e := InspectRecoveryInventory(context.Background(), q); e == nil {
				t.Fatal("accepted invalid PID context")
			}
		})
	}
	write("2000000101")
	if e := os.Chmod(name, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := InspectRecoveryInventory(context.Background(), q); e == nil {
		t.Fatal("accepted public PID file")
	}
	if e := os.Chmod(name, 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Chown(name, 0, 61002); e != nil {
		t.Fatal(e)
	}
	if _, e := InspectRecoveryInventory(context.Background(), q); e == nil {
		t.Fatal("accepted foreign helper group")
	}
	// The root inspector group is unrelated to the captured helper group.
	if e := os.Chown(filepath.Join(q.FleetProfile.Workspace, "fleet", owner), 0, 61002); e != nil {
		t.Fatal(e)
	}
	if _, e := InspectRecoveryInventory(context.Background(), q); e != nil {
		t.Fatal("rejected captured historical helper group", e)
	}
	if e := os.Remove(name); e != nil {
		t.Fatal(e)
	}
	if _, e := InspectRecoveryInventory(context.Background(), q); e != nil {
		t.Fatal("absence must remain non-authoritative", e)
	}
}
