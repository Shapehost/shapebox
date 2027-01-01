//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && (ins01rollback || ins01fleet)

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
)

func ins01FixtureJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal("fixture encoding")
	}
	return raw
}

func ins01FixtureMaintenance(q ins01FixtureSnapshot, at time.Time) machines.NodeMaintenancePlan {
	return machines.NodeMaintenancePlan{NodeID: q.Node, Pool: q.Pool, InventoryState: q.State, Cordoned: true,
		MaintenanceMode: machines.NodeModeCordoned, LastMaintenanceTransition: &q.Transition,
		LastHeartbeat: &q.Heartbeat, HeartbeatCurrent: true, ReportedGenerationSHA256: q.Generation,
		Machines: []machines.NodeMaintenanceMachine{}, RuntimeDrained: true,
		Upgrade: machines.NodeUpgradePreflight{Allowed: true, Blockers: []string{}, Reasons: []string{}}, GeneratedAt: at}
}

func testINS01FixtureExchange(t *testing.T, a, b ins01FixtureSnapshot, result ins01ParentResult) {
	t.Helper()
	wire := ins01FixtureJSON(t, result)
	want := result.fixture
	for _, mode := range []string{"ok", "reverse", "malformed", "absent", "cancel", "disconnected"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			parent, child := net.Pipe()
			defer parent.Close()
			defer child.Close()
			if parent.SetDeadline(time.Now().Add(2*time.Second)) != nil {
				t.Fatal("deadline")
			}
			current := result
			if mode == "cancel" {
				cancel()
			}
			if mode == "absent" {
				current.fixture = nil
			}
			if mode == "disconnected" {
				parent.Close()
			}
			finished := make(chan error, 1)
			go func() {
				err := current.returnToParent(ctx, ctx, child)
				child.Close()
				finished <- err
			}()
			var sent ins01FixtureReadings
			err := ins01Receive(parent, &sent)
			if mode == "absent" || mode == "cancel" || mode == "disconnected" {
				if err == nil || <-finished == nil {
					t.Fatal("unreviewed report")
				}
				return
			}
			if err != nil || sent.Runtime != want.Runtime || !bytes.Equal(sent.Before, want.Before) || !bytes.Equal(sent.After, want.After) ||
				(sent.Forward == nil) != (want.Forward == nil) || sent.Forward != nil && *sent.Forward != *want.Forward {
				t.Fatal("reports")
			}
			plans := ins01FixturePlans{ins01FixtureJSON(t, ins01FixtureMaintenance(a, a.At)), ins01FixtureJSON(t, ins01FixtureMaintenance(b, b.At))}
			if mode == "reverse" {
				plans.Before, plans.After = plans.After, plans.Before
			}
			if mode == "malformed" {
				plans.After = []byte("{}")
			}
			if ins01Send(parent, plans) != nil {
				t.Fatal("plan exchange")
			}
			var digests ins01FixtureDigests
			err = ins01Receive(parent, &digests)
			if mode != "ok" {
				if err == nil || <-finished == nil {
					t.Fatal("bad plan accepted")
				}
				return
			}
			first, errA := ins01BindFixture(want.Before, plans.Before)
			last, errB := ins01BindFixture(want.After, plans.After)
			if err != nil || errA != nil || errB != nil || digests.Before != ins01Digest(first) || digests.After != ins01Digest(last) {
				t.Fatal("plan binding")
			}
			var delivered ins01ParentResult
			if ins01Receive(parent, &delivered) != nil || !bytes.Equal(ins01FixtureJSON(t, delivered), wire) || <-finished != nil {
				t.Fatal("receipt changed")
			}
		})
	}
}
