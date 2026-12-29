package hostruntime

import (
	"encoding/json"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"strings"
	"testing"
)

func TestFleetMixedProfilesReserveOncePerOwner(t *testing.T) {
	large := runtimeprofile.Legacy()
	large.VCPUs = 2
	large.MemoryMiB = 1024
	large.DiskMiB = 512
	entries := map[string]fleetEntry{"a": {}, "b": {RuntimeProfile: &large}, "restart": {Owner: "b", RuntimeProfile: &large}}
	active := map[string]bool{"a": true, "b": true}
	retained := map[string]bool{"a": true, "b": true}
	r := sumFleetResources(entries, active, retained)
	if r != (fleetResources{3, 2304, 1792}) {
		t.Fatalf("mixed reservation %+v", r)
	}
	delete(active, "b")
	r = sumFleetResources(entries, active, retained)
	if r != (fleetResources{1, 768, 1792}) {
		t.Fatalf("stop must retain disk %+v", r)
	}
	delete(retained, "b")
	r = sumFleetResources(entries, active, retained)
	if r != (fleetResources{1, 768, 768}) {
		t.Fatalf("delete must release disk %+v", r)
	}
}
func TestRuntimeProfileLegacyEncodingAndExactBinding(t *testing.T) {
	for _, v := range []any{Profile{}, PersistentStatus{}, fleetEntry{}, restartRecord{}} {
		b, e := json.Marshal(v)
		if e != nil || strings.Contains(string(b), "runtime_profile") {
			t.Fatalf("legacy serialization changed: %s %v", b, e)
		}
	}
	shape := runtimeprofile.Legacy()
	a := fleetEntry{RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256()}
	b := a
	b.RuntimeProfile = cloneRuntimeProfile(a.RuntimeProfile)
	if !sameFleetEntry(a, b) {
		t.Fatal("equivalent decoded shape rejected")
	}
	b.RuntimeProfile.PidsMax++
	if sameFleetEntry(a, b) {
		t.Fatal("changed immutable shape accepted")
	}
	if !validRuntimeProfile(a.RuntimeProfile, a.RuntimeProfileSHA256) || validRuntimeProfile(b.RuntimeProfile, b.RuntimeProfileSHA256) {
		t.Fatal("digest binding failed")
	}
	if sameRuntimeProfile(nil, &shape) {
		t.Fatal("explicit shape must not silently rewrite legacy identity")
	}
}
func TestRuntimeProfileCgroupLimits(t *testing.T) {
	shape := runtimeprofile.Legacy()
	shape.VCPUs = 2
	shape.MemoryMiB = 1024
	shape.PidsMax = 128
	limits := runtimeCgroupLimits(shape)
	if limits["cpu.max"] != "200000 100000" || limits["memory.max"] != "1610612736" || limits["pids.max"] != "128" {
		t.Fatalf("limits %+v", limits)
	}
}

func TestFleetDamageCharges(t *testing.T) {
	shape := runtimeprofile.Legacy()
	shape.VCPUs = 2
	shape.MemoryMiB = 1024
	entries := map[string]fleetEntry{"source": {OperationID: "source", RuntimeUID: 65536}}
	var u damageReservationsUsage
	target := fleetEntry{OperationID: "target", RuntimeUID: 65537, RuntimeProfile: &shape}
	if e := u.add(entries, target); e != nil {
		t.Fatal(e)
	}
	for _, v := range []fleetEntry{target, {OperationID: "source", RuntimeUID: 65538, RuntimeProfile: &shape}, {OperationID: "other", RuntimeUID: 65536, RuntimeProfile: &shape}, {OperationID: "other", RuntimeUID: 65537, RuntimeProfile: &shape}, {OperationID: "target", RuntimeUID: 65538, RuntimeProfile: &shape}} {
		if e := u.add(entries, v); e != ErrRecoveryRequired {
			t.Fatal("collision", e)
		}
	}
	if len(entries) != 1 || len(u.ids) != 1 || u.compute != (fleetResources{2, 1536, 0}) {
		t.Fatal("reservation charge changed", u)
	}
}
