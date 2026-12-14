package checkpointpublication

import (
	"errors"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hoststack"
)

type crossHostFixture struct {
	m              checkpoint.Manifest
	platform, pool string
	target         ClassTarget
	q              ClassQualification
	r              [2]CanaryReceipt
}

func (f crossHostFixture) check() error {
	return CheckCrossHostClass(f.m, f.platform, f.pool, f.target, f.q, f.r)
}

func newCrossHostFixture(t *testing.T) crossHostFixture {
	t.Helper()
	h := classFixtureHash
	f := crossHostFixture{m: classFixtureManifest(), platform: h("kvm"), pool: "pool"}
	f.m.Source.NodeID = strings.Repeat("a", 32)
	f.m.Compatibility.HostID = h("source")
	c, err := ClassFor(f.m, f.platform)
	if err != nil {
		t.Fatal(err)
	}
	digest := c.SHA256()
	f.target = ClassTarget{
		Member: ClassMember{strings.Repeat("b", 32), h("target")},
		Pool:   f.pool, QualifiedClassSHA256: digest, Observed: c,
		Stack:            hoststack.Status{Version: 1, State: hoststack.StateSanctioned, BaselineSHA256: h("stack"), CurrentSHA256: h("stack")},
		CheckpointImport: 1, Ready: true, Qualified: true, NetworkQualified: true, Capacity: true,
	}
	// The qualifying pair can be other members of the same pool.
	a := ClassMember{strings.Repeat("c", 32), h("left")}
	b := ClassMember{strings.Repeat("d", 32), h("right")}
	f.q = ClassQualification{Pool: f.pool, ClassSHA256: digest, AdminRecorded: true, Current: true, ReceiptSHA256: [2]string{h("forward"), h("reverse")}}
	for i, pin := range f.q.ReceiptSHA256 {
		f.r[i] = CanaryReceipt{Source: a, Target: b, Pool: f.pool, ClassSHA256: digest, ReceiptSHA256: pin,
			AdminCanary: true, PlatformProject: true, PlannedRelinquish: true, Settled: true, ContinuityPassed: true}
		a, b = b, a
	}
	return f
}

func TestCrossHostClass(t *testing.T) {
	f := newCrossHostFixture(t)
	if err := f.check(); err != nil {
		t.Fatal(err)
	}
	other := classFixtureHash("other")
	for _, tc := range []struct {
		name   string
		want   error
		change func(*crossHostFixture)
	}{
		{"missing record", ErrClassUnqualified, func(f *crossHostFixture) { f.q = ClassQualification{} }},
		{"no administrator", ErrClassUnqualified, func(f *crossHostFixture) { f.q.AdminRecorded = false }},
		{"revoked", ErrClassUnqualified, func(f *crossHostFixture) { f.q.Revoked = true }},
		{"superseded", ErrClassUnqualified, func(f *crossHostFixture) { f.q.Current = false }},
		{"wrong class", ErrClassUnqualified, func(f *crossHostFixture) { f.q.ClassSHA256 = other }},
		{"other pool", ErrClassUnqualified, func(f *crossHostFixture) { f.q.Pool = "other" }},
		{"one way", ErrClassUnqualified, func(f *crossHostFixture) { f.r[1].Source = f.r[0].Source; f.r[1].Target = f.r[0].Target }},
		{"same canary node", ErrClassUnqualified, func(f *crossHostFixture) { f.r[0].Source.NodeID = f.r[0].Target.NodeID; f.r[1].Target = f.r[0].Source }},
		{"same canary host", ErrClassUnqualified, func(f *crossHostFixture) { f.r[0].Source.HostID = f.r[0].Target.HostID; f.r[1].Target = f.r[0].Source }},
		{"invalid canary", ErrClassUnqualified, func(f *crossHostFixture) { f.r[0].Source.NodeID = ""; f.r[1].Target = f.r[0].Source }},
		{"repeat receipt", ErrClassUnqualified, func(f *crossHostFixture) {
			f.q.ReceiptSHA256[1] = f.q.ReceiptSHA256[0]
			f.r[1].ReceiptSHA256 = f.q.ReceiptSHA256[1]
		}},
		{"invalid pins", ErrClassUnqualified, func(f *crossHostFixture) { f.q.ReceiptSHA256[1] = ""; f.r[1].ReceiptSHA256 = "" }},
		{"invalid manifest", checkpoint.ErrManifest, func(f *crossHostFixture) { f.m.Compatibility.HostBootID = "" }},
		{"missing source host", ErrInvalid, func(f *crossHostFixture) { f.m.Compatibility.HostID = "unknown" }},
		{"invalid target", ErrInvalid, func(f *crossHostFixture) { f.target.Member.NodeID = "node-1" }},
		{"invalid pool", ErrInvalid, func(f *crossHostFixture) { f.pool = strings.Repeat("x", 129) }},
		{"source return", ErrSourceHost, func(f *crossHostFixture) { f.target.Member = ClassMember{f.m.Source.NodeID, f.m.Compatibility.HostID} }},
		{"reenrolled", ErrSourceHost, func(f *crossHostFixture) { f.target.Member.HostID = f.m.Compatibility.HostID }},
		{"source node", ErrSourceHost, func(f *crossHostFixture) { f.target.Member.NodeID = f.m.Source.NodeID }},
		{"stale qualification", ErrClassMismatch, func(f *crossHostFixture) { f.target.QualifiedClassSHA256 = other }},
		{"changed helper", ErrClassMismatch, func(f *crossHostFixture) { f.target.Observed.HostKernel += " updated" }},
		{"changed platform", ErrClassMismatch, func(f *crossHostFixture) { f.platform = other }},
		{"wrong target pool", ErrTargetUnavailable, func(f *crossHostFixture) { f.target.Pool = "other" }},
		{"not ready", ErrTargetUnavailable, func(f *crossHostFixture) { f.target.Ready = false }},
		{"not qualified", ErrTargetUnavailable, func(f *crossHostFixture) { f.target.Qualified = false }},
		{"network", ErrTargetUnavailable, func(f *crossHostFixture) { f.target.NetworkQualified = false }},
		{"no capacity", ErrTargetUnavailable, func(f *crossHostFixture) { f.target.Capacity = false }},
		{"maintenance", ErrTargetUnavailable, func(f *crossHostFixture) { f.target.Maintenance = true }},
		{"draining", ErrTargetUnavailable, func(f *crossHostFixture) { f.target.Draining = true }},
		{"missing capability", ErrTargetUnavailable, func(f *crossHostFixture) { f.target.CheckpointImport = 0 }},
		{"unknown capability", ErrTargetUnavailable, func(f *crossHostFixture) { f.target.CheckpointImport = 2 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := f
			tc.change(&changed)
			if err := changed.check(); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestCrossHostCanaryReceipts(t *testing.T) {
	f := newCrossHostFixture(t)
	for name, change := range map[string]func(*CanaryReceipt){
		"missing":           func(r *CanaryReceipt) { *r = CanaryReceipt{} },
		"wrong pin":         func(r *CanaryReceipt) { r.ReceiptSHA256 = classFixtureHash("other") },
		"wrong class":       func(r *CanaryReceipt) { r.ClassSHA256 = classFixtureHash("other") },
		"wrong pool":        func(r *CanaryReceipt) { r.Pool = "other" },
		"different pair":    func(r *CanaryReceipt) { r.Source.NodeID = strings.Repeat("e", 32) },
		"different host":    func(r *CanaryReceipt) { r.Target.HostID = classFixtureHash("other") },
		"ordinary restore":  func(r *CanaryReceipt) { r.AdminCanary = false },
		"tenant":            func(r *CanaryReceipt) { r.PlatformProject = false },
		"failover":          func(r *CanaryReceipt) { r.PlannedRelinquish = false },
		"unsettled":         func(r *CanaryReceipt) { r.Settled = false },
		"failed continuity": func(r *CanaryReceipt) { r.ContinuityPassed = false },
	} {
		t.Run(name, func(t *testing.T) {
			for i := range f.r {
				changed := f
				change(&changed.r[i])
				if err := changed.check(); err != ErrClassUnqualified {
					t.Fatalf("receipt %d got %v", i, err)
				}
			}
		})
	}
}

func TestCrossHostStack(t *testing.T) {
	f := newCrossHostFixture(t)
	for name, status := range map[string]hoststack.Status{
		"missing":     {},
		"unverified":  {Version: 1, State: hoststack.StateUnverified},
		"unbaselined": {Version: 1, State: hoststack.StateUnbaselined},
		"incomplete":  {Version: 1, State: hoststack.StateSanctioned},
		"changed":     {Version: 1, State: hoststack.StateChanged, BaselineSHA256: classFixtureHash("baseline"), CurrentSHA256: classFixtureHash("changed"), ChangedFields: []string{hoststack.FieldKernel}},
	} {
		t.Run(name, func(t *testing.T) {
			changed := f
			changed.target.Stack = status
			want := hoststack.ReasonUnverified
			if name == "changed" {
				want = hoststack.ReasonChanged
			}
			var refusal *hoststack.Refusal
			if err := changed.check(); !errors.As(err, &refusal) || refusal.Reason != want {
				t.Fatalf("got %v, want %s", err, want)
			}
		})
	}
}
