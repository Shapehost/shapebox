//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Limits are part of the typed allocation: journaled in the intent before any
// kernel mutation, rendered only into the owning namespace's table (whose
// digest binds them), and removed with that table on teardown.
func TestPersistentNetworkLimitsJournaledAppliedAndRemoved(t *testing.T) {
	requireForwarding(t)
	requirePoolTransactionLock(t)
	k := newPoolKernel()
	workspace := privatePoolWorkspace(t)
	a := poolFixture(t, k, workspace, strings.Repeat("a", 32))
	b := poolFixture(t, k, workspace, strings.Repeat("b", 32))
	if a.Limits() != (runtimeprofile.NetworkLimits{}) {
		t.Fatal("limits reported before allocation")
	}
	for _, bad := range []runtimeprofile.NetworkLimits{{EgressKbps: 1}, {MaxConnections: runtimeprofile.MaxMaxConnections + 1}} {
		if e := a.SetLimits(bad); !errors.Is(e, ErrInvalid) {
			t.Fatalf("out-of-bounds limits accepted: %+v", bad)
		}
	}
	if e := a.SetLimits(tightGuestLimits); e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	if e := a.Setup(ctx, 61001); e != nil {
		t.Fatal(e)
	}
	if e := b.Setup(ctx, 61001); e != nil { // no SetLimits: defaults, never unlimited
		t.Fatal(e)
	}
	if e := a.SetLimits(testGuestLimits); !errors.Is(e, ErrInvalid) {
		t.Fatal("limits changed after allocation")
	}
	if a.Limits() != tightGuestLimits || b.Limits() != runtimeprofile.DefaultNetworkLimits() {
		t.Fatalf("effective limits: %+v %+v", a.Limits(), b.Limits())
	}
	for _, n := range []*PersistentNetwork{a, b} {
		raw, e := os.ReadFile(filepath.Join(workspace, "persistent-network", n.claim.ID+".intent.json"))
		var intent poolClaim
		if e != nil || json.Unmarshal(raw, &intent) != nil || intent.Limits != n.Limits() || !intent.valid() {
			t.Fatalf("intent does not journal the limits: %s", raw)
		}
		inner := k.tables[n.claim.Namespace][n.net.table]
		host := k.tables[""][n.net.table]
		l := n.Limits()
		for _, rule := range []string{"ct count over " + itoa(l.MaxConnections) + " ", "limit rate over " + itoa(l.EgressBytesPerSecond()) + " bytes/second", "limit rate over " + itoa(l.IngressBytesPerSecond()) + " bytes/second"} {
			if !strings.Contains(inner, rule) {
				t.Fatalf("namespace table lacks %q", rule)
			}
		}
		if strings.Contains(host, "limit rate") || strings.Contains(host, "ct count") {
			t.Fatal("host table carries a limiter")
		}
	}
	if a.claim.NamespacePolicySHA256 == b.claim.NamespacePolicySHA256 {
		t.Fatal("different limits must yield different namespace policy digests")
	}
	for _, n := range []*PersistentNetwork{a, b} {
		if e := n.Close(ctx); e != nil {
			t.Fatal(e)
		}
		if _, ok := k.tables[n.claim.Namespace][n.net.table]; ok {
			t.Fatal("namespace table (and its limiter state) survived teardown")
		}
		if _, ok := k.tables[""][n.net.table]; ok {
			t.Fatal("host table survived teardown")
		}
	}
	// Setup refuses to run with an incomplete limit set even if one is forced.
	c := poolFixture(t, k, workspace, strings.Repeat("c", 32))
	c.claim.Limits = runtimeprofile.NetworkLimits{EgressKbps: 2_000}
	if e := c.Setup(ctx, 61001); !errors.Is(e, ErrInvalid) {
		t.Fatal("incomplete limits reached setup", e)
	}
}

func TestPoolClaimLimitsValidation(t *testing.T) {
	c := poolClaim{Version: 1, ID: strings.Repeat("a", 32), Namespace: "ac-persistent-" + strings.Repeat("a", 32), Slot: 1, Owner: strings.Repeat("b", 64), Uplink: "eth0", CreatedAt: time.Unix(1, 0)}
	if !c.valid() {
		t.Fatal("claim journaled before limits must stay readable")
	}
	c.Limits = tightGuestLimits
	if !c.valid() {
		t.Fatal("complete limits refused")
	}
	for _, bad := range []runtimeprofile.NetworkLimits{{EgressKbps: 2_000}, {EgressKbps: 1, IngressKbps: 1, EgressPacketsPerSecond: 1, NewConnectionsPerSecond: 1, MaxConnections: 1}} {
		c.Limits = bad
		if c.valid() {
			t.Fatalf("journal with partial or out-of-bounds limits accepted: %+v", bad)
		}
	}
	raw, _ := json.Marshal(poolClaim{Version: 1})
	if strings.Contains(string(raw), "limits") {
		t.Fatal("zero limits must keep the historical journal encoding")
	}
}

func itoa(v int64) string { return strconv.FormatInt(v, 10) }

// Launch and restore build the pool network from the runtime profile they run
// (a restore runs the checkpoint's own profile), so the journaled limits are
// that profile's effective limits; a profile with invalid limits never yields a
// network handle.
func TestProfilePersistentNetworkCarriesProfileLimits(t *testing.T) {
	workspace := privatePoolWorkspace(t)
	id := strings.Repeat("c", 32)
	partial := runtimeprofile.Legacy()
	partial.Network = runtimeprofile.NetworkLimits{EgressKbps: 2_000, MaxConnections: 64}
	tight := runtimeprofile.Legacy()
	tight.Network = tightGuestLimits
	invalid := runtimeprofile.Legacy()
	invalid.Network = runtimeprofile.NetworkLimits{MaxConnections: runtimeprofile.MinMaxConnections - 1}
	for _, c := range []struct {
		shape *runtimeprofile.Shape
		want  runtimeprofile.NetworkLimits
	}{
		{nil, runtimeprofile.DefaultNetworkLimits()},
		{&tight, tightGuestLimits},
		{&partial, partial.EffectiveNetworkLimits()},
	} {
		n, e := newProfilePersistentNetwork(Profile{RuntimeProfile: c.shape, networkWorkspace: workspace}, id, "ac-persistent-"+id)
		if e != nil || n.claim.Limits != c.want || !n.claim.Limits.Complete() {
			t.Fatalf("profile %+v: limits %+v, %v; want %+v", c.shape, n, e, c.want)
		}
	}
	if partial.EffectiveNetworkLimits().EgressKbps != 2_000 || partial.EffectiveNetworkLimits().IngressKbps != runtimeprofile.DefaultIngressKbps {
		t.Fatal("partial profile limits")
	}
	if n, e := newProfilePersistentNetwork(Profile{RuntimeProfile: &invalid, networkWorkspace: workspace}, id, "ac-persistent-"+id); n != nil || !errors.Is(e, ErrInvalid) {
		t.Fatalf("invalid profile limits yielded a network: %v", e)
	}
}
