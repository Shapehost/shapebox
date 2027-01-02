//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && !ins01rollback && ins01fleet

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestINS01PeerForwardCapability(t *testing.T) {
	pending := upgradegrant.Pending{Plan: ins01Digest([]byte("plan")), Authorization: ins01Digest([]byte("authorization"))}
	terminal := upgradegrant.Terminal{Plan: pending.Plan, Authorization: pending.Authorization, Receipt: ins01Digest([]byte("receipt")), Outcome: "completed"}
	stale := terminal
	stale.Receipt = terminal.Plan
	other := pending
	other.Authorization = terminal.Receipt
	for _, tc := range []struct {
		name  string
		raw   []byte
		first bool
		want  string
	}{
		{"pending", ins01FixtureJSON(t, pending), true, "pending"},
		{"terminal", ins01FixtureJSON(t, terminal), false, "terminal"},
		{"early terminal", ins01FixtureJSON(t, terminal), true, ""},
		{"old receipt", ins01FixtureJSON(t, stale), false, ""},
		{"other grant", ins01FixtureJSON(t, other), false, ""},
		{"first omission", nil, true, ""},
		{"later omission", nil, false, "absent"},
		{"null", []byte("null"), false, ""},
		{"bad", []byte("{}"), false, ""},
		{"oversize", bytes.Repeat([]byte(" "), 16385), false, ""},
	} {
		if v := ins01ForwardCapability(tc.raw, terminal, tc.first); v != tc.want {
			t.Error(tc.name, v)
		}
	}
}

func TestINS01PeerForwardFleet(t *testing.T) {
	pin, _, steps := ins01QualificationFixture(t)
	pin.reg.TargetHelper = ins01TargetHelper
	first := steps[2]
	r := pin.reg
	key := base64.RawURLEncoding.EncodeToString(r.Certificate[:])
	pin.head = machines.UpgradeIssuerHead{InstallSHA256: ins01Digest([]byte("install")), Sequence: 1, CanonicalBytes: 100,
		HeadSHA256: ins01Digest([]byte("entry")), PublicKey: key, KeyID: executiongrant.KeyIDFor(key)}
	at := r.Intent.Add(-time.Second)
	a := ins01FixtureSnapshot{
		Version: 1, Phase: "before", At: at, Nodes: 1, Install: pin.head.InstallSHA256,
		IssuerKey: pin.head.KeyID, Head: pin.head.HeadSHA256, EntryBytes: pin.head.CanonicalBytes,
		Authorization: r.Pending.Authorization,
		Node:          r.Node, Pool: "fixture", State: "Ready", Certificate: hex.EncodeToString(r.Certificate[:]), Expires: r.Expires,
		Sequence: r.Sequence - 1, Heartbeat: at.Add(-30 * time.Second), Generation: r.SourceGeneration,
		Epoch: 1, Qualification: strings.Repeat("a", 64), Accepted: at.Add(-20 * time.Second), ValidUntil: r.Expires,
		Smoke: true, Policy: true, Scope: "linux_microvm", VCPUs: 4, Memory: 4096, Disk: 4096,
		Transition: machines.NodeMaintenanceTransitionRecord{Sequence: 1, From: "unconfigured", To: machines.NodeModeCordoned,
			Source: "capacity", ActorID: strings.Repeat("c", 32), At: at.Add(-20 * time.Second)},
	}

	b := a
	b.Phase, b.Sequence, b.Heartbeat, b.At = "after", r.Sequence, first.heartbeat, first.at.Add(time.Second)
	b.Generation, b.Epoch, b.Accepted, b.Qualification, b.ValidUntil = r.Generation, first.epoch, first.accepted.Time, first.digest, first.valid.Time
	out := upgradegrant.Terminal{Plan: r.Pending.Plan, Authorization: r.Pending.Authorization, Receipt: ins01Digest([]byte("receipt")), Outcome: "completed"}
	runtime := ins01FixtureRuntime{Version: 1, PlanSHA256: out.Plan, ReceiptSHA256: out.Receipt}
	runtime.Source.GenerationSHA256, runtime.Target.GenerationSHA256 = a.Generation, b.Generation
	runtime.Source.ExecutableSHA256, runtime.Target.ExecutableSHA256 = ins01Digest([]byte("source agent")), r.TargetHelper
	runtime.Source.NodeInvocation, runtime.Target.NodeInvocation = strings.Repeat("3", 32), strings.Repeat("4", 32)
	raw := func(q any) []byte { return ins01FixtureJSON(t, q) }
	pair := ins01FixtureReadings{Before: raw(a), After: raw(b), Runtime: runtime, Forward: &ins01FixtureOutcome{Capability: "pending", Report: "unreported"}}
	if !pair.forwardBound(pin, first, out) {
		t.Fatal("valid forward fixture")
	}
	later := b
	later.Sequence++
	later.Heartbeat = later.At
	observed := pair
	observed.After = raw(later)
	observed.Forward = &ins01FixtureOutcome{Capability: "terminal", Report: "unreported"}
	if !observed.forwardBound(pin, first, out) {
		t.Fatal("valid later heartbeat")
	}
	settled := observed
	settled.Forward = &ins01FixtureOutcome{Capability: "terminal", Report: "reported"}
	if !settled.forwardBoundStatus(pin, first, out, "reported") || settled.forwardBound(pin, first, out) ||
		observed.forwardBoundStatus(pin, first, out, "reported") {
		t.Fatal("settled and unsettled inventory must stay distinct")
	}
	settled.After = raw(b)
	if settled.forwardBoundStatus(pin, first, out, "reported") {
		t.Fatal("pending sequence accepted as settled")
	}
	settled.After = raw(later)
	for _, status := range []string{"absent", "pending"} {
		settled.Forward.Capability = status
		if settled.forwardBoundStatus(pin, first, out, "reported") {
			t.Fatal("settled without a terminal advertisement")
		}
	}
	for name, change := range map[string]func(*ins01FixtureSnapshot){
		"older qualification": func(q *ins01FixtureSnapshot) { q.Qualification = a.Qualification },
		"not the same read":   func(q *ins01FixtureSnapshot) { q.Accepted = q.Accepted.Add(-time.Second) },
		"old epoch":           func(q *ins01FixtureSnapshot) { q.Epoch = a.Epoch },
		"old sequence":        func(q *ins01FixtureSnapshot) { q.Sequence = a.Sequence },
		"before receipt":      func(q *ins01FixtureSnapshot) { q.At = first.at.Add(-time.Second) },
		"other grant":         func(q *ins01FixtureSnapshot) { q.Authorization = q.Qualification },
		"issuer changed":      func(q *ins01FixtureSnapshot) { q.Head = q.Authorization },
		"source generation":   func(q *ins01FixtureSnapshot) { q.Generation = a.Generation },
		"stale service":       func(q *ins01FixtureSnapshot) { q.Invocation = runtime.Source.NodeInvocation },
		"heartbeat replaced":  func(q *ins01FixtureSnapshot) { q.Heartbeat = q.At },
		"reservation":         func(q *ins01FixtureSnapshot) { q.Counts.MachineReservations++ },
		"checkpoint":          func(q *ins01FixtureSnapshot) { q.Counts.Checkpoints++ },
		"capacity":            func(q *ins01FixtureSnapshot) { q.VCPUs++ },
		"maintenance":         func(q *ins01FixtureSnapshot) { q.Transition.Sequence++ },
	} {
		got, snapshot := pair, b
		change(&snapshot)
		got.After = raw(snapshot)
		if got.forwardBound(pin, first, out) {
			t.Error(name)
		}
	}
	for name, change := range map[string]func(*ins01FixtureReadings){
		"no status":      func(q *ins01FixtureReadings) { q.Forward = nil },
		"reported":       func(q *ins01FixtureReadings) { q.Forward.Report = "reported" },
		"early terminal": func(q *ins01FixtureReadings) { q.Forward.Capability = "terminal" },
		"old target":     func(q *ins01FixtureReadings) { q.Runtime.Target.ExecutableSHA256 = q.Runtime.Source.ExecutableSHA256 },
		"other receipt":  func(q *ins01FixtureReadings) { q.Runtime.ReceiptSHA256 = q.Runtime.PlanSHA256 },
		"swap":           func(q *ins01FixtureReadings) { q.Before, q.After = q.After, q.Before },
	} {
		got, role := pair, *pair.Forward
		got.Forward = &role
		change(&got)
		if got.forwardBound(pin, first, out) {
			t.Error(name)
		}
	}
	result := ins01ParentResult{Terminal: out, Review: ins01Digest([]byte("review")), fixture: &pair}
	wire := raw(result)
	if bytes.Contains(wire, []byte("qualification")) || bytes.Contains(wire, []byte("unreported")) {
		t.Fatal("fixture leaked into ordinary response")
	}
	testINS01FixtureExchange(t, a, b, result)
}
