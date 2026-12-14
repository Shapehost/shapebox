//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Fill the allocation journal while every slot is occupied. Removing old
// releases can restore journal headroom but must never free a live slot.
func TestTenantNetworkPruneFullPool(t *testing.T) {
	x := newTenantFixture(t)
	withTenantClock(t, x.now)
	const (
		qualified = 100
		owners    = 8
		eligible  = 4*tenantNetworkBatch + 20
		tenants   = persistentNetworkRecords - qualified - persistentNetworkSlots
	)
	for i := range owners {
		owner := tenantID("a", i)
		x.route(t, owner, owner)
		x.stop(t, owner, owner, x.now.Add(-96*time.Hour))
	}
	expired := map[string]bool{}
	for i := range tenants {
		owner := tenantID("a", i%owners)
		id := tenantID("b", i)
		at := x.now.Add(-72 * time.Hour)
		if i < eligible {
			expired[id] = true
		} else {
			at = x.now.Add(-12 * time.Hour)
		}
		at = at.Add(time.Duration(i) * time.Second)
		x.route(t, owner, id)
		x.stop(t, owner, id, at.Add(time.Minute))
		x.alloc(t, owner, tenantClaim(id, i%persistentNetworkSlots+1, at, false), true)
	}
	for i := range qualified {
		id := tenantID("c", i)
		claim := tenantClaim(id, i%persistentNetworkSlots+1, x.now.Add(-48*time.Hour), false)
		claim.Namespace = "ac-qualification-" + id
		x.alloc(t, "", claim, true)
	}
	live := map[string]bool{}
	for i := range persistentNetworkSlots {
		id := fmt.Sprintf("d%09d%022d", i, i)
		live[id] = true
		x.alloc(t, "", tenantClaim(id, i+1, x.now, false), false)
	}
	refuse := func(want error) {
		t.Helper()
		id := tenantID("e", 0)
		n, err := NewPersistentNetwork(x.root, id, "ac-persistent-"+id)
		if err != nil {
			t.Fatal(err)
		}
		n.net.executor = func(context.Context, string, string, ...string) ([]byte, error) {
			t.Fatal("unexpected network operation")
			return nil, ErrInvalid
		}
		if err = n.Setup(t.Context(), 1000); !errors.Is(err, want) {
			t.Fatalf("setup got %v, want %v", err, want)
		}
	}
	refuse(ErrRecoveryRequired)
	// Cancel as the first tombstone is linked. The in-flight batch must
	// finish both unlink phases before the next renewal starts.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	setDurableHook(t, func(op durableOp) error {
		if op.Done && op.Kind == "link" && strings.HasPrefix(op.Label, "tenant-network-tombstone:") {
			cancel()
		}
		return nil
	})
	c := tenantPruneCase{x: x}
	state := qualificationRetentionState{report: func(QualificationRetentionEvent) {}}
	for removed := 0; ; {
		r, err := c.prune(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if removed == 0 && !errors.Is(ctx.Err(), context.Canceled) {
			t.Fatal("missed cancellation boundary")
		}
		ctx = t.Context()
		batch := min(tenantNetworkBatch, eligible-removed)
		removed += batch
		want := TenantNetworkPoolOccupancy{
			Observed: true, Allocations: persistentNetworkRecords - removed,
			Limit: persistentNetworkRecords, Removed: batch,
			Kept: TenantNetworkKept{
				Newest: tenantNetworkRetainNode,
				Recent: tenants - eligible - tenantNetworkRetainNode,
				Batch:  eligible - removed,
			},
		}
		if r.Occupancy != want || r.Unlinked != 3*batch {
			t.Fatalf("removed %d got %+v want %+v", removed, r, want)
		}
		event := state.observePool(r.Occupancy)
		if (event != nil) != (want.Allocations >= tenantNetworkOccupancyReport) || (event != nil && event.Allocations != want.Allocations) {
			t.Fatalf("unexpected occupancy report %+v", event)
		}
		t.Logf("allocations=%d removed=%d high=%t", want.Allocations, batch, event != nil)
		if batch == 0 {
			break
		}
	}
	refuse(ErrBusy)
	pool, err := readPool(x.root)
	if err != nil || len(pool) != persistentNetworkRecords-eligible {
		t.Fatal("pool after prune", len(pool), err)
	}
	for id, claim := range x.claims {
		entry, present := pool[id]
		if expired[id] {
			raw, err := os.ReadFile(filepath.Join(x.tombstoneDir(x.owner[id]), id+".json"))
			want, _ := json.Marshal(claim)
			if present || err != nil || !bytes.Equal(raw, want) {
				t.Fatal("release not relocated", id, err)
			}
			continue
		}
		if !present || entry.Claim != claim || !entry.Active || entry.Released == live[id] {
			t.Fatal("retained claim changed", id)
		}
	}
}
