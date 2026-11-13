//go:build linux

package hostruntime

import (
	"context"
	"strings"
	"testing"
)

func TestFleetRecoveryRequiresExactRouteAndRetainsUncertainReservation(t *testing.T) {
	f := fleetTestFixture(t)
	id := strings.Repeat("1", 32)
	v := fleetTestRoute(t, f, id, id)
	r := RecoveryRequest{OperationID: id, CommandSHA256: strings.Repeat("f", 64), RecoveryID: strings.Repeat("2", 32)}
	if _, e := f.RecoverStopped(context.Background(), r); e != ErrProfileConflict {
		t.Fatal("hash mismatch", e)
	}
	r.CommandSHA256 = v.CommandSHA256
	// A published route without complete started/ownership journals cannot retire.
	if _, e := f.RecoverStopped(context.Background(), r); e == nil {
		t.Fatal("unproven owner recovered")
	}
	if f.runtimeLock == nil {
		t.Fatal("uncertain reservation released")
	}
	defer f.runtimeLock.Close()
	entries, e := f.entries()
	if e != nil {
		t.Fatal(e)
	}
	active, retained, e := f.usage(entries)
	if e != nil || active != 1 || retained != 1 {
		t.Fatal("uncertain accounting", active, retained, e)
	}
}
