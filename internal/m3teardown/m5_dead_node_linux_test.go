//go:build linux

package m3teardown

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

// The w5-i2 dead node form over the W5 abandon fixture: the node unit as M-B
// attempt 2 left it (failed/failed after systemd's restarts, exit-code with
// status 1, no revoked.json), revoked on the CP only, every certificate the
// CP issued for it expired.

// makeDead puts the fixture's node into the dead form with the CP evidence.
func (mf *m5Fixture) makeDead() {
	mf.t.Helper()
	mf.revokedNodeDown("failed", "failed")
	mf.host.lab.details[NodeUnit] = deadDetail()
	if err := os.Remove(mf.env.path(NodeState + "/revoked.json")); err != nil {
		mf.t.Fatal(err)
	}
	mf.host.lab.deadNode = deadEvidence()
}

func newDeadNodeFixture(t *testing.T) *m5AbandonFixture {
	t.Helper()
	af := newM5W5AbandonFixture(t)
	af.makeDead()
	return af
}

// TestM5W5DeadNodeEndToEnd: plan binds the dead form (unit fields, exit
// record, the CP evidence); apply stops and resets the unit as for any
// failed node, re-reads the evidence before every changing step while the
// database exists, and records the binding in the receipt.
func TestM5W5DeadNodeEndToEnd(t *testing.T) {
	af := newDeadNodeFixture(t)
	sha, m, err := af.planM5()
	if err != nil {
		t.Fatal(err)
	}
	dn := m.M5.DeadNode
	if dn == nil || m.M5.RevokedExit != RevokedExitDead || m.M5.RevokedSeen {
		t.Fatalf("manifest node binding %+v exit %q marker %v", dn, m.M5.RevokedExit, m.M5.RevokedSeen)
	}
	if dn.Form != RevokedExitDead || dn.ActiveState != "failed" || dn.SubState != "failed" || dn.MainPID != 0 || dn.Detail != deadDetail() || dn.Restarts != [2]int{5, 6} || !reflect.DeepEqual(dn.Evidence, deadEvidence()) {
		t.Fatalf("dead node binding %+v", dn)
	}
	if m.M5.NodeDetail != deadDetail() || m.Units[NodeUnit].ActiveState != "failed" {
		t.Fatalf("unit record %+v %+v", m.M5.NodeDetail, m.Units[NodeUnit])
	}
	planReads := af.host.lab.deadNodeReads
	r, err := af.apply(sha)
	if err != nil {
		t.Fatal(err)
	}
	if r.M5 == nil || r.M5.DeadNode == nil || !reflect.DeepEqual(*r.M5.DeadNode, *dn) || r.M5.RevokedMarker || !r.NodeRevoked {
		t.Fatalf("receipt %+v", r.M5)
	}
	if af.host.stops[NodeUnit] != 1 || af.host.resets[NodeUnit] == 0 {
		t.Fatalf("node stops %d resets %d", af.host.stops[NodeUnit], af.host.resets[NodeUnit])
	}
	// 00, 01, 02, 02q, 03, 04, 05, 06, 07 and 08 (before its drop intent)
	// each re-read the evidence at least once; none after the drop.
	if n := af.host.lab.deadNodeReads - planReads; n < 10 {
		t.Fatalf("apply re-read the dead node evidence %d times", n)
	}
	if af.host.catalog.DatabaseExists {
		t.Fatal("database kept")
	}
	// A re-run is a no-op: the database is gone, so the evidence is not
	// read again, and the unit is still the reset form.
	reads := af.host.lab.deadNodeReads
	if _, err = af.apply(sha); err != nil {
		t.Fatal(err)
	}
	if af.host.lab.deadNodeReads != reads || af.host.stops[NodeUnit] != 1 {
		t.Fatal("the re-run read the dropped database or stopped the node again")
	}
}

// TestM5W5DeadNodePlanRefusesNearMisses: every form next to the dead one
// refuses, with nothing written.
func TestM5W5DeadNodePlanRefusesNearMisses(t *testing.T) {
	detail := func(f func(d *UnitDetail)) func(af *m5AbandonFixture) {
		return func(af *m5AbandonFixture) {
			d := af.host.lab.details[NodeUnit]
			f(&d)
			af.host.lab.details[NodeUnit] = d
		}
	}
	unit := func(active, sub string, pid int) func(af *m5AbandonFixture) {
		return func(af *m5AbandonFixture) {
			u := af.host.units[NodeUnit]
			u.ActiveState, u.SubState, u.MainPID = active, sub, pid
			af.host.units[NodeUnit] = u
		}
	}
	ev := func(f func(e *DeadNodeEvidence)) func(af *m5AbandonFixture) {
		return func(af *m5AbandonFixture) { f(&af.host.lab.deadNode) }
	}
	cases := []struct {
		name string
		edit func(af *m5AbandonFixture)
		want string
	}{
		{"running (no identity)", unit("active", "running", 4242), "main process 4242 is not the exact service identity"},
		{"activating/auto-restart", unit("activating", "auto-restart", 0), "unexpected agents-cloud-node.service state"},
		{"activating/start", unit("activating", "start", 0), "unexpected agents-cloud-node.service state"},
		{"failed with a process", unit("failed", "failed", 4242), "unexpected agents-cloud-node.service state"},
		{"inactive/dead after restarts, no marker (success-path rule)", func(af *m5AbandonFixture) {
			unit("inactive", "dead", 0)(af)
			detail(func(d *UnitDetail) { d.Result = "success" })(af)
		}, "clean exit 77"},
		{"inactive/dead collected, no marker", func(af *m5AbandonFixture) {
			unit("inactive", "dead", 0)(af)
			af.host.lab.details[NodeUnit] = UnitDetail{Result: "success"}
		}, "revoked.json"},
		{"Result success", detail(func(d *UnitDetail) { d.Result = "success" }), "dead form"},
		{"Result signal", detail(func(d *UnitDetail) { d.Result, d.ExecMainCode, d.ExecMainStatus = "signal", 2, 15 }), "dead form"},
		{"Result start-limit-hit", detail(func(d *UnitDetail) { d.Result = "start-limit-hit" }), "dead form"},
		{"Result timeout", detail(func(d *UnitDetail) { d.Result = "timeout" }), "dead form"},
		{"status 77", detail(func(d *UnitDetail) { d.ExecMainStatus = 77 }), "dead form"},
		{"status 0", detail(func(d *UnitDetail) { d.ExecMainStatus = 0 }), "dead form"},
		{"NRestarts 4", detail(func(d *UnitDetail) { d.NRestarts = 4 }), "dead form"},
		{"NRestarts 7", detail(func(d *UnitDetail) { d.NRestarts = 7 }), "dead form"},
		{"no exec record", detail(func(d *UnitDetail) { d.ExecMainPID, d.ExecMainStartMonotonic = 0, 0 }), "dead form"},
		{"cert not expired", ev(func(e *DeadNodeEvidence) { e.CertExpired = false }), "has not expired"},
		{"a valid rotated cert", ev(func(e *DeadNodeEvidence) { e.Unexpired = 1 }), "has not expired"},
		{"revoked_at missing", ev(func(e *DeadNodeEvidence) { e.RevokedAt = "" }), "revoked_at not set"},
		{"evidence of another node", ev(func(e *DeadNodeEvidence) { e.ID = strings.Repeat("1", 32) }), "another node"},
		{"open recovery ticket", ev(func(e *DeadNodeEvidence) { e.RecoveriesOpen = 1 }), "recovery ticket"},
		{"CP row not revoked", func(af *m5AbandonFixture) {
			af.host.cp.Nodes[0].State, af.host.cp.Nodes[0].Revoked = "Validating", false
		}, "node is not revoked"},
		{"no dead form bound", func(af *m5AbandonFixture) { af.a.DeadNode = nil }, "unexpected agents-cloud-node.service state"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			af := newDeadNodeFixture(t)
			c.edit(af)
			_, _, err := af.planM5()
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("plan: %v (want %q)", err, c.want)
			}
			if ok, _ := exists(af.env.path(StateDir + "/" + manifestName)); ok {
				t.Fatal("a refused plan wrote a manifest")
			}
		})
	}
	t.Run("not-reached with the dead unit", func(t *testing.T) {
		af := newDeadNodeFixture(t)
		af.host.cp.Nodes[0].State, af.host.cp.Nodes[0].Revoked = "Validating", false
		_, _, err := af.env.Plan(context.Background(), PlanOptions{BootID: BootID, Revocation: RevocationNotReached, Database: DatabaseDrop})
		if err == nil || !strings.Contains(err.Error(), "only --revocation revoked") {
			t.Fatalf("plan: %v", err)
		}
	})
}

// TestM5DeadNodeRefusedOutsideW5: the success path and the W3c shape refuse
// the same dead unit and evidence (#472's rule is theirs alone).
func TestM5DeadNodeRefusedOutsideW5(t *testing.T) {
	t.Run("success path", func(t *testing.T) {
		mf := newM5Fixture(t)
		mf.makeDead()
		if _, _, err := mf.planM5(); err == nil || !strings.Contains(err.Error(), "unexpected agents-cloud-node.service state") {
			t.Fatalf("plan: %v", err)
		}
	})
	t.Run("w3c-f4", func(t *testing.T) {
		af := newM5AbandonFixture(t)
		af.makeDead()
		if _, _, err := af.planM5(); err == nil || !strings.Contains(err.Error(), "unexpected agents-cloud-node.service state") {
			t.Fatalf("plan: %v", err)
		}
	})
	t.Run("w5-i2 #472 form still plans", func(t *testing.T) {
		af := newM5W5AbandonFixture(t)
		_, m, err := af.planM5()
		if err != nil || m.M5.DeadNode != nil || !m.M5.RevokedSeen || m.M5.RevokedExit == RevokedExitDead {
			t.Fatalf("plan: %v %+v", err, m)
		}
	})
}

// TestM5W5DeadNodeApplyRechecks: drift after the plan refuses at the next
// changing step: before anything stops, after the node stop, and late (just
// before the database drop), with nothing beyond it done.
func TestM5W5DeadNodeApplyRechecks(t *testing.T) {
	early := map[string]func(af *m5AbandonFixture){
		"started and failed again": func(af *m5AbandonFixture) {
			d := af.host.lab.details[NodeUnit]
			d.ExecMainPID, d.ExecMainStartMonotonic = d.ExecMainPID+40, d.ExecMainStartMonotonic+1000
			af.host.lab.details[NodeUnit] = d
		},
		"one more restart": func(af *m5AbandonFixture) {
			d := af.host.lab.details[NodeUnit]
			d.NRestarts = 6
			af.host.lab.details[NodeUnit] = d
		},
		"reset by someone": func(af *m5AbandonFixture) {
			u := af.host.units[NodeUnit]
			u.ActiveState, u.SubState = "inactive", "dead"
			af.host.units[NodeUnit] = u
			af.host.lab.details[NodeUnit] = UnitDetail{Result: "success"}
		},
		"activating": func(af *m5AbandonFixture) {
			u := af.host.units[NodeUnit]
			u.ActiveState, u.SubState = "activating", "auto-restart"
			af.host.units[NodeUnit] = u
		},
		"revoked_at cleared":   func(af *m5AbandonFixture) { af.host.lab.deadNode.RevokedAt = "" },
		"revoked_at rewritten": func(af *m5AbandonFixture) { af.host.lab.deadNode.RevokedAt = "2026-11-23T21:00:00.000000Z" },
		"a new certificate":    func(af *m5AbandonFixture) { af.host.lab.deadNode.Unexpired = 1 },
		"a recovery ticket":    func(af *m5AbandonFixture) { af.host.lab.deadNode.RecoveriesOpen = 1 },
		"another expired cert": func(af *m5AbandonFixture) {
			e := &af.host.lab.deadNode
			e.Certificates = append(append([]DeadNodeCertificate(nil), e.Certificates...), DeadNodeCertificate{Fingerprint: strings.Repeat("ef", 32), Status: "overlap", NotAfter: "2026-11-23T11:30:00.000000Z", Expired: true})
		},
	}
	for name, drift := range early {
		t.Run("before any stop: "+name, func(t *testing.T) {
			af := newDeadNodeFixture(t)
			sha := af.mustPlanAbandon()
			drift(af)
			if _, err := af.apply(sha); err == nil || !strings.Contains(err.Error(), stepRecheck) {
				t.Fatalf("apply: %v", err)
			}
			if af.host.stops[NodeUnit] != 0 || af.host.stops[HelperUnit] != 0 {
				t.Fatal("a unit stopped after the drift")
			}
		})
	}
	t.Run("started after the node stop", func(t *testing.T) {
		af := newDeadNodeFixture(t)
		sha := af.mustPlanAbandon()
		af.env.Fault = func(p string) error {
			if p == stepNodeStop+":after-gone" {
				// Someone started the reset unit and it failed again.
				af.host.lab.details[NodeUnit] = UnitDetail{Result: "success", ExecMainCode: 1, ExecMainStatus: 1, ExecMainPID: 777, ExecMainStartMonotonic: 777}
			}
			return nil
		}
		if _, err := af.apply(sha); err == nil || !strings.Contains(err.Error(), stepHelperStop) || !strings.Contains(err.Error(), "dead node unit changed") {
			t.Fatalf("apply: %v", err)
		}
		if af.host.stops[HelperUnit] != 0 {
			t.Fatal("the helper stopped after the drift")
		}
	})
	t.Run("unrevoked just before the drop", func(t *testing.T) {
		af := newDeadNodeFixture(t)
		sha := af.mustPlanAbandon()
		af.env.Fault = func(p string) error {
			if p == "dump:after-chmod" {
				af.host.lab.deadNode.RevokedAt = ""
			}
			return nil
		}
		_, err := af.apply(sha)
		if err == nil || !strings.Contains(err.Error(), "revoked_at not set") {
			t.Fatalf("apply: %v", err)
		}
		if !af.host.catalog.DatabaseExists || len(af.host.drops) != 0 || af.host.lab.unmounts != 0 {
			t.Fatal("the database or the lab filesystem was removed after the drift")
		}
	})
	t.Run("crash inside the node stop resumes", func(t *testing.T) {
		for _, point := range []string{stepNodeStop + ":after-stop", stepNodeStop + ":after-gone"} {
			af := newDeadNodeFixture(t)
			sha := af.mustPlanAbandon()
			af.env.Fault = func(p string) error {
				if p == point {
					return errors.New("injected crash")
				}
				return nil
			}
			if _, err := af.apply(sha); err == nil || !strings.Contains(err.Error(), "injected crash") {
				t.Fatalf("%s: %v", point, err)
			}
			af.env.Fault = nil
			if _, err := af.apply(sha); err != nil {
				t.Fatalf("%s resume: %v", point, err)
			}
		}
	})
}

// TestM5W5DeadNodeManifestBinding: a dead-form manifest applies only under
// the binding that planned it.
func TestM5W5DeadNodeManifestBinding(t *testing.T) {
	af := newDeadNodeFixture(t)
	sha := af.mustPlanAbandon()
	form := *af.a.DeadNode
	af.a.DeadNode.MaxRestarts = 7
	if _, err := af.apply(sha); err == nil {
		t.Fatal("a widened restart bound applied the manifest")
	}
	af.a.DeadNode = nil
	if _, err := af.apply(sha); err == nil {
		t.Fatal("a shape without the dead form applied the manifest")
	}
	a := af.spec.Abandon
	af.spec.Abandon = nil
	if _, err := af.apply(sha); err == nil {
		t.Fatal("the success path applied a dead-form manifest")
	}
	af.spec.Abandon = a
	af.a.DeadNode = &form
	if af.host.stops[NodeUnit] != 0 {
		t.Fatal("a refused binding stopped the node")
	}
	if _, err := af.apply(sha); err != nil {
		t.Fatal(err)
	}
}

// TestM5W5ExitPlanRefusesDeadUnitAtApply (review of #607): a w5-i2 plan that
// bound #472's form (the unit inactive/dead after exit 77, revoked.json)
// refuses at apply a node unit found failed/failed before r4's node stop.
// m5NodeUnitAccepted accepts the dead form for the shape; only a plan that
// bound it (m5.dead_node) may proceed with it, as before #607.
func TestM5W5ExitPlanRefusesDeadUnitAtApply(t *testing.T) {
	af := newM5W5AbandonFixture(t)
	sha, m, err := af.planM5()
	if err != nil || m.M5.DeadNode != nil || !m.M5.RevokedSeen {
		t.Fatalf("plan: %v", err)
	}
	af.revokedNodeDown("failed", "failed")
	af.host.lab.details[NodeUnit] = deadDetail()
	af.host.lab.deadNode = deadEvidence()
	if _, err = af.apply(sha); err == nil || !strings.Contains(err.Error(), stepRecheck) || !strings.Contains(err.Error(), "not the dead node form") {
		t.Fatalf("apply: %v", err)
	}
	if af.host.stops[NodeUnit] != 0 || af.host.stops[HelperUnit] != 0 || af.host.lab.deadNodeReads != 0 {
		t.Fatal("a unit stopped, or the dead node evidence was read, for a #472 plan")
	}
	// The unit back in the planned form applies.
	af.revokedNodeDown("inactive", "dead")
	af.host.lab.details[NodeUnit] = m.M5.NodeDetail
	if _, err = af.apply(sha); err != nil {
		t.Fatal(err)
	}
}

// TestM5W5DeadNodeLateRechecks (review of #607): after 01 only the reset form
// passes (the planned failed form back means another start and exit), and
// the guard before the receipt catches a unit started after the last step.
func TestM5W5DeadNodeLateRechecks(t *testing.T) {
	t.Run("planned form after the node stop", func(t *testing.T) {
		af := newDeadNodeFixture(t)
		sha := af.mustPlanAbandon()
		af.env.Fault = func(p string) error {
			if p == stepNodeStop+":after-gone" {
				u := af.host.units[NodeUnit]
				u.ActiveState, u.SubState = "failed", "failed"
				af.host.units[NodeUnit] = u
				af.host.lab.details[NodeUnit] = deadDetail()
			}
			return nil
		}
		if _, err := af.apply(sha); err == nil || !strings.Contains(err.Error(), stepHelperStop) || !strings.Contains(err.Error(), "dead node unit changed") {
			t.Fatalf("apply: %v", err)
		}
		if af.host.stops[HelperUnit] != 0 {
			t.Fatal("the helper stopped after the drift")
		}
	})
	t.Run("started after the last step", func(t *testing.T) {
		af := newDeadNodeFixture(t)
		sha, m, err := af.planM5()
		if err != nil {
			t.Fatal(err)
		}
		accounts := Accounts(m.CPAccount)
		last := "account:after-userdel:" + accounts[len(accounts)-1].Name
		af.env.Fault = func(p string) error {
			if p == last {
				u := af.host.units[NodeUnit]
				u.ActiveState, u.SubState, u.MainPID = "failed", "failed", 0
				af.host.units[NodeUnit] = u
				af.host.lab.details[NodeUnit] = UnitDetail{Result: "exit-code", NRestarts: 1, ExecMainCode: 1, ExecMainStatus: 1, ExecMainPID: 999, ExecMainStartMonotonic: 999}
			}
			return nil
		}
		r, err := af.apply(sha)
		if err == nil || r != nil || !strings.Contains(err.Error(), "dead node unit changed") || strings.Contains(err.Error(), "12-account") {
			t.Fatalf("apply: %v %+v", err, r)
		}
	})
}

// TestM5W5DeadNodeManifestConsistency (review of #607): a dead-form manifest
// is consistent only with the marker false, the node detail equal to the
// binding's and the planned unit failed/failed.
func TestM5W5DeadNodeManifestConsistency(t *testing.T) {
	af := newDeadNodeFixture(t)
	_, m, err := af.planM5()
	if err != nil {
		t.Fatal(err)
	}
	if !m5ManifestConsistent(m) {
		t.Fatal("planned manifest inconsistent")
	}
	m.M5.RevokedSeen = true
	if m5ManifestConsistent(m) {
		t.Fatal("consistent with revoked_marker true")
	}
	m.M5.RevokedSeen = false
	d := m.M5.NodeDetail
	m.M5.NodeDetail.NRestarts = 6
	if m5ManifestConsistent(m) {
		t.Fatal("consistent with the node detail differing from the dead node binding")
	}
	m.M5.NodeDetail = d
	u := m.Units[NodeUnit]
	pu := u
	pu.ActiveState, pu.SubState = "inactive", "dead"
	m.Units[NodeUnit] = pu
	if m5ManifestConsistent(m) {
		t.Fatal("consistent with the planned unit inactive/dead")
	}
	m.Units[NodeUnit] = u
	if !m5ManifestConsistent(m) {
		t.Fatal("restored manifest inconsistent")
	}
}
