package serviceinstall

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
)

type fakeForwarding struct {
	s          ForwardingSnapshot
	writes     []string
	fail       string
	unexpected bool
}

func (f *fakeForwarding) Observe(context.Context) (ForwardingSnapshot, error) { return f.s, nil }
func (f *fakeForwarding) Write(k string, v int) error {
	f.writes = append(f.writes, k)
	if k == f.fail {
		return errors.New("injected write failure")
	}
	copy := map[string]int{}
	for key, value := range f.s.Values {
		copy[key] = value
	}
	f.s.Values = copy
	f.s.Values[k] = v
	if k == "ip_forward" {
		for key := range copy {
			if len(key) >= 11 && key[len(key)-11:] == "/forwarding" {
				copy[key] = v
			}
		}
		copy["all/accept_redirects"] = 1 - v
		if f.unexpected {
			copy["all/rp_filter"] = 0
		}
	}
	return nil
}
func forwardingFixture() ForwardingSnapshot {
	return ForwardingSnapshot{BootID: "00000000-0000-0000-0000-000000000001", Kernel: "6.8.0-149-generic", Namespace: "net:[1]", Interfaces: map[string]int{"eth0": 2}, Values: map[string]int{"ip_forward": 0, "all/forwarding": 0, "default/forwarding": 0, "eth0/forwarding": 0, "all/accept_redirects": 1, "eth0/accept_redirects": 1, "all/rp_filter": 2}}
}
func TestForwardingBoundedTransitionAndRollback(t *testing.T) {
	before := forwardingFixture()
	io := &fakeForwarding{s: before}
	if e := enableForwarding(context.Background(), io, before); e != nil {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(io.writes, []string{"ip_forward", "all/accept_redirects"}) {
		t.Fatal(io.writes)
	}
	if e := restoreForwarding(context.Background(), io, before); e != nil {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(io.s, before) {
		t.Fatal(io.s)
	}
}
func TestForwardingNoopAndUnexpectedDelta(t *testing.T) {
	before := forwardingFixture()
	before.Values["ip_forward"] = 1
	before.Values["all/forwarding"] = 1
	io := &fakeForwarding{s: before}
	if e := enableForwarding(context.Background(), io, before); e != nil || len(io.writes) != 0 {
		t.Fatal(e, io.writes)
	}
	before = forwardingFixture()
	io = &fakeForwarding{s: before, unexpected: true}
	if e := enableForwarding(context.Background(), io, before); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(io.writes, []string{"ip_forward"}) {
		t.Fatal("rewrote unrelated field", io.writes)
	}
}
func TestForwardingWriteFailureCannotSucceed(t *testing.T) {
	for _, key := range []string{"ip_forward", "all/accept_redirects"} {
		before := forwardingFixture()
		io := &fakeForwarding{s: before, fail: key}
		if e := enableForwarding(context.Background(), io, before); e == nil {
			t.Fatal(key)
		}
	}
}
func TestForwardingSnapshotRejectsUnknownOrUnsafe(t *testing.T) {
	s := forwardingFixture()
	if !validForwardingSnapshot(s) {
		t.Fatal("valid fixture rejected")
	}
	s.Values["all/new_key"] = 1
	if validForwardingSnapshot(s) {
		t.Fatal("unknown key accepted")
	}
	delete(s.Values, "all/new_key")
	s.Interfaces["../bad"] = 3
	if validForwardingSnapshot(s) {
		t.Fatal("unsafe name accepted")
	}
}
func TestForwardingDefaultOmittedAndUnitsUnchanged(t *testing.T) {
	b, _ := json.Marshal(Config{})
	var fields map[string]any
	json.Unmarshal(b, &fields)
	if _, ok := fields["managed_ipv4_forwarding"]; ok {
		t.Fatal(string(b))
	}
	p := Plan{}
	node, helper := renderUnits(p)
	p.Forwarding = &ForwardingPlan{}
	newnode, newhelper := renderUnits(p)
	if node != newnode || helper == newhelper {
		t.Fatal("optional unit binding incorrect")
	}
	b, _ = json.Marshal(Plan{})
	json.Unmarshal(b, &fields)
	if _, ok := fields["forwarding"]; ok {
		t.Fatal(string(b))
	}
}

func TestForwardingRecoveryRejectsDriftAndNewBoot(t *testing.T) {
	before := forwardingFixture()
	for _, current := range []ForwardingSnapshot{before, forwardingPartial(before), forwardingTarget(before)} {
		if !recoverableForwarding(current, before) {
			t.Fatal("known crash boundary refused")
		}
	}
	changed := forwardingTarget(before)
	changed.Values["all/rp_filter"] = 0
	if recoverableForwarding(changed, before) {
		t.Fatal("external drift adopted")
	}
	changed = forwardingTarget(before)
	changed.BootID = "00000000-0000-0000-0000-000000000002"
	if recoverableForwarding(changed, before) {
		t.Fatal("prior boot restored")
	}
}
func TestBoundedFeatureParsingRejectsRequestedAndActiveLRO(t *testing.T) {
	names := make([]byte, 64)
	copy(names[32:], "rx-lro")
	features := make([]byte, 16)
	if e := validateLROFeatures(names, features, 2); e != nil {
		t.Fatal(e)
	}
	for _, offset := range []int{4, 8} {
		binary.NativeEndian.PutUint32(features[offset:], 2)
		if e := validateLROFeatures(names, features, 2); e == nil {
			t.Fatal("LRO accepted", offset)
		}
		binary.NativeEndian.PutUint32(features[offset:], 0)
	}
	if e := validateLROFeatures(names[:32], features, 2); e == nil {
		t.Fatal("truncated names")
	}
	copy(names[:32], "rx-lro")
	if e := validateLROFeatures(names, features, 2); e == nil {
		t.Fatal("duplicate feature")
	}
}

type driftRollback struct{ fakeForwarding }

func (f *driftRollback) Write(k string, v int) error {
	e := f.fakeForwarding.Write(k, v)
	if e == nil {
		f.s.Interfaces = map[string]int{"eth0": 99}
	}
	return e
}
func TestRollbackStopsAfterInterfaceReplacement(t *testing.T) {
	before := forwardingFixture()
	f := &driftRollback{fakeForwarding{s: forwardingTarget(before)}}
	if e := restoreForwarding(context.Background(), f, before); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal(e)
	}
	if len(f.writes) != 1 {
		t.Fatal("wrote after interface identity changed", f.writes)
	}
}

func TestForwardingPreparationLosesLock(t *testing.T) {
	for _, allowed := range []int{0, 1, 2} {
		before := forwardingFixture()
		io := &fakeForwarding{s: before}
		checked := lockedForwardingIO{io, func() bool { return len(io.writes) < allowed }}
		err := enableForwarding(t.Context(), checked, before)
		if len(io.writes) != allowed || (allowed < 2 && !errors.Is(err, ErrRecoveryRequired)) || (allowed == 2 && err != nil) {
			t.Fatalf("allowed %d writes, got %v, error %v", allowed, io.writes, err)
		}
	}
}
