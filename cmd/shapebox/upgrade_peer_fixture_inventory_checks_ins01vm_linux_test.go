//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01rollback

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func ins01FixtureSamples(r upgradegrant.RollbackHeartbeatRegistration) (ins01FixtureSnapshot, ins01FixtureSnapshot, ins01RestartRow) {
	at := r.Intent.Add(-time.Second)
	a := ins01FixtureSnapshot{
		Version: 1, Phase: "before", At: at, Nodes: 1, Install: r.Binding.FromReceiptSHA256,
		IssuerKey: strings.Repeat("9", 64), Head: r.IssuerHeadSHA256, EntryBytes: 1400,
		Authorization: r.Binding.AuthorizationSHA256,
		Node:          r.Node, Pool: "fixture", State: "Ready", Certificate: hex.EncodeToString(r.Certificate[:]), Expires: r.Expires,
		Sequence: r.Sequence - 1, Heartbeat: at.Add(-30 * time.Second), Generation: r.SourceGeneration,
		Epoch: 1, Qualification: strings.Repeat("a", 64), Accepted: at.Add(-20 * time.Second), ValidUntil: r.Expires,
		Smoke: true, Policy: true, Scope: "linux_microvm", VCPUs: 4, Memory: 4096, Disk: 4096,
		Transition: machines.NodeMaintenanceTransitionRecord{Sequence: 1, From: "unconfigured", To: machines.NodeModeCordoned,
			Source: "capacity", ActorID: strings.Repeat("c", 32), At: at.Add(-20 * time.Second)},
	}
	b := a
	b.Phase, b.At = "after", r.RollbackIntent.Add(5*time.Second)
	b.Sequence, b.Heartbeat = r.Sequence, r.RollbackIntent.Add(time.Second)
	b.Epoch, b.Generation, b.Invocation = 2, r.Generation, strings.Repeat("d", 32)
	b.Qualification, b.Accepted = strings.Repeat("b", 64), b.At.Add(-time.Second)
	first := ins01RestartRow{at: b.Heartbeat.Add(time.Millisecond), heartbeat: b.Heartbeat, sequence: b.Sequence,
		epoch: b.Epoch, generation: b.Generation, invocation: b.Invocation, armed: true}
	return a, b, first
}

func ins01FixtureJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal("fixture encoding")
	}
	return raw
}

func TestINS01FixtureNoSession(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for _, w := range []*ins01RestartWitness{nil, {}} {
		if raw, err := w.fixtureInventory(ctx, nil); err == nil || raw != nil {
			t.Error("unbound source inventory")
		}
	}
	cancel()
	r := ins01HealthFixture()
	if raw, err := (&ins01RestartWitness{}).fixtureInventory(ctx, &r); err == nil || raw != nil {
		t.Error("canceled restoration")
	}
}

func TestINS01FixtureSnapshots(t *testing.T) {
	r := ins01HealthFixture()
	a, b, first := ins01FixtureSamples(r)
	raw := func(q ins01FixtureSnapshot) []byte { return ins01FixtureJSON(t, q) }
	if !ins01FixturePair(raw(a), raw(b), r) || !b.restored(r, first) || ins01FixturePair(raw(b), raw(a), r) {
		t.Fatal("fixture pairing")
	}
	later := b
	later.Sequence++
	later.Invocation = ""
	later.Heartbeat = b.At
	if !later.restored(r, first) || !ins01FixturePair(raw(a), raw(later), r) {
		t.Fatal("valid ordinary later heartbeat refused")
	}
	c := upgradegrant.RollbackHeartbeatConfirmation{Registration: r, Invocation: first.invocation, AcceptedAt: first.heartbeat}
	verified := b.At.Add(-time.Millisecond)
	if !b.confirmed(r, first, c, verified) || !later.confirmed(r, first, c, verified) || !b.confirmed(r, first, c, b.At) {
		t.Fatal("confirmed heartbeat or receipt boundary refused")
	}
	mismatched := c
	mismatched.AcceptedAt = c.AcceptedAt.Add(time.Millisecond)
	wrong := c
	wrong.Invocation = strings.Repeat("3", 32)
	reused := later
	reused.Invocation = first.invocation
	if b.confirmed(r, first, mismatched, verified) || later.confirmed(r, first, mismatched, verified) ||
		later.confirmed(r, first, wrong, verified) || reused.restored(r, first) ||
		b.confirmed(r, first, c, b.At.Add(time.Nanosecond)) || b.confirmed(r, first, c, c.AcceptedAt.Add(-time.Nanosecond)) ||
		b.confirmed(r, first, c, time.Time{}) {
		t.Fatal("accepted detached confirmation, repeated invocation or impossible receipt timing")
	}
	for name, change := range map[string]func(*ins01FixtureSnapshot){
		"issuer":                func(q *ins01FixtureSnapshot) { q.Head = q.IssuerKey },
		"issuer key":            func(q *ins01FixtureSnapshot) { q.IssuerKey = q.Head },
		"issuer size":           func(q *ins01FixtureSnapshot) { q.EntryBytes++ },
		"authorization":         func(q *ins01FixtureSnapshot) { q.Authorization = q.Qualification },
		"other node":            func(q *ins01FixtureSnapshot) { q.Node = strings.Repeat("d", 32) },
		"other enrollment":      func(q *ins01FixtureSnapshot) { q.Certificate = q.Generation },
		"other install":         func(q *ins01FixtureSnapshot) { q.Install = q.Generation },
		"wrong generation":      func(q *ins01FixtureSnapshot) { q.Generation = a.Generation },
		"second node":           func(q *ins01FixtureSnapshot) { q.Nodes++ },
		"machine":               func(q *ins01FixtureSnapshot) { q.Counts.Machines++ },
		"checkpoint":            func(q *ins01FixtureSnapshot) { q.Counts.Checkpoints++ },
		"machine reservation":   func(q *ins01FixtureSnapshot) { q.Counts.MachineReservations++ },
		"checkpoint hold":       func(q *ins01FixtureSnapshot) { q.Counts.CheckpointHolds++ },
		"snapshot hold":         func(q *ins01FixtureSnapshot) { q.Counts.SnapshotHolds++ },
		"publication hold":      func(q *ins01FixtureSnapshot) { q.Counts.PublicationHolds++ },
		"preview hold":          func(q *ins01FixtureSnapshot) { q.Counts.PreviewHolds++ },
		"other phase":           func(q *ins01FixtureSnapshot) { q.Phase = "before" },
		"old sequence":          func(q *ins01FixtureSnapshot) { q.Sequence-- },
		"old epoch":             func(q *ins01FixtureSnapshot) { q.Epoch-- },
		"other capacity":        func(q *ins01FixtureSnapshot) { q.Memory++ },
		"changed mode":          func(q *ins01FixtureSnapshot) { q.Transition.Sequence++ },
		"expired":               func(q *ins01FixtureSnapshot) { q.Expires = q.At },
		"old qualification":     func(q *ins01FixtureSnapshot) { q.Qualification = a.Qualification },
		"policy lost":           func(q *ins01FixtureSnapshot) { q.Policy = false },
		"expired qualification": func(q *ins01FixtureSnapshot) { q.ValidUntil = q.At },
		"future heartbeat":      func(q *ins01FixtureSnapshot) { q.Heartbeat = q.At.Add(time.Second) },
		"stale heartbeat":       func(q *ins01FixtureSnapshot) { q.Heartbeat = q.At.Add(-2 * time.Minute) },
	} {
		q := b
		change(&q)
		if ins01FixturePair(raw(a), raw(q), r) {
			t.Error(name)
		}
	}
	late := a
	late.At = r.Intent
	if ins01FixturePair(raw(late), raw(b), r) {
		t.Error("source observation after fault")
	}
	for _, invocation := range []string{"", strings.Repeat("f", 32)} {
		q := b
		q.Invocation = invocation
		if q.restored(r, first) {
			t.Error("unbound original heartbeat")
		}
	}
	first.armed = false
	if later.restored(r, first) {
		t.Error("later heartbeat supplanted unproven first POST")
	}
}

func ins01FixtureMaintenance(q ins01FixtureSnapshot, at time.Time) machines.NodeMaintenancePlan {
	return machines.NodeMaintenancePlan{NodeID: q.Node, Pool: q.Pool, InventoryState: q.State, Cordoned: true,
		MaintenanceMode: machines.NodeModeCordoned, LastMaintenanceTransition: &q.Transition,
		LastHeartbeat: &q.Heartbeat, HeartbeatCurrent: true, ReportedGenerationSHA256: q.Generation,
		Machines: []machines.NodeMaintenanceMachine{}, RuntimeDrained: true,
		Upgrade: machines.NodeUpgradePreflight{Allowed: true, Blockers: []string{}, Reasons: []string{}}, GeneratedAt: at}
}

func TestINS01BindFixture(t *testing.T) {
	a, b, _ := ins01FixtureSamples(ins01HealthFixture())
	for _, q := range []ins01FixtureSnapshot{a, b} {
		sqlRaw := ins01FixtureJSON(t, q)
		at := q.At.Add(-ins01FixtureWindow)
		if q.Phase == "after" {
			at = q.At.Add(ins01FixtureWindow)
		}
		get := ins01FixtureMaintenance(q, at)
		raw := ins01FixtureJSON(t, get)
		doc, err := ins01BindFixture(sqlRaw, append(bytes.Clone(raw), '\n'))
		if err != nil || !bytes.Contains(doc, sqlRaw) || !bytes.Contains(doc, raw) {
			t.Fatal("canonical reports or exact window refused", q.Phase)
		}
		for name, change := range map[string]func(*machines.NodeMaintenancePlan){
			"phase order":   func(p *machines.NodeMaintenancePlan) { p.GeneratedAt = q.At.Add(q.At.Sub(at)) },
			"stale":         func(p *machines.NodeMaintenancePlan) { p.GeneratedAt = at.Add(at.Sub(q.At)) },
			"other node":    func(p *machines.NodeMaintenancePlan) { p.NodeID = strings.Repeat("b", 32) },
			"other pool":    func(p *machines.NodeMaintenancePlan) { p.Pool = "other" },
			"state":         func(p *machines.NodeMaintenancePlan) { p.InventoryState = "Validating" },
			"generation":    func(p *machines.NodeMaintenancePlan) { p.ReportedGenerationSHA256 = q.Install },
			"heartbeat":     func(p *machines.NodeMaintenancePlan) { p.LastHeartbeat = nil },
			"transition":    func(p *machines.NodeMaintenancePlan) { p.LastMaintenanceTransition = nil },
			"draining":      func(p *machines.NodeMaintenancePlan) { p.MaintenanceMode = machines.NodeModeDraining },
			"machines null": func(p *machines.NodeMaintenancePlan) { p.Machines = nil },
			"retained":      func(p *machines.NodeMaintenancePlan) { p.RetainedDisks++ },
			"runtime":       func(p *machines.NodeMaintenancePlan) { p.RuntimeDrained = false },
			"blocked":       func(p *machines.NodeMaintenancePlan) { p.Upgrade.Blockers = []string{q.Node} },
			"reasons null":  func(p *machines.NodeMaintenancePlan) { p.Upgrade.Reasons = nil },
		} {
			p := get
			change(&p)
			if out, err := ins01BindFixture(sqlRaw, ins01FixtureJSON(t, p)); err == nil || out != nil {
				t.Error(q.Phase, name)
			}
		}
		for _, bad := range [][]byte{
			nil, append([]byte(`{"extra":true,`), raw[1:]...), append([]byte(`{"cordoned":true,`), raw[1:]...),
			bytes.Replace(raw, []byte(`"retained_disks":0,`), nil, 1), append(bytes.Clone(raw), '0'), bytes.Repeat([]byte(" "), 16385),
		} {
			if _, err := ins01BindFixture(sqlRaw, bad); err == nil {
				t.Error("malformed endpoint body")
			}
		}
		if _, err := ins01BindFixture(bytes.Replace(sqlRaw, []byte(`"machines":0,`), nil, 1), raw); err == nil {
			t.Error("missing SQL result treated as empty")
		}
	}
}
