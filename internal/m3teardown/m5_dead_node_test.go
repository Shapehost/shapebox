package m3teardown

import (
	"strings"
	"testing"
)

// The dead node form's pure rules (m5_dead_node.go), without a fixture.

// deadDetail is the unit's exit record M-B attempt 2 printed (18:23:16Z):
// failed with exit-code, status 1, after systemd's own restarts.
func deadDetail() UnitDetail {
	return UnitDetail{Result: "exit-code", NRestarts: 5, ExecMainCode: 1, ExecMainStatus: 1, ExecMainPID: 245137, ExecMainStartMonotonic: 29651234567}
}

func deadEvidence() DeadNodeEvidence {
	fp := strings.Repeat("ab", 32)
	return DeadNodeEvidence{ID: w5Abandon.Node, State: "Revoked", RevokedAt: "2026-11-23T20:10:00.123456Z", CertFingerprint: fp,
		CertNotAfter: "2026-11-23T11:12:44.000000Z", CertExpired: true,
		Certificates: []DeadNodeCertificate{
			{Fingerprint: strings.Repeat("cd", 32), Status: "retired", NotAfter: "2026-11-23T10:12:44.000000Z", Expired: true},
			{Fingerprint: fp, Status: "active", NotAfter: "2026-11-23T11:12:44.000000Z", Expired: true},
		},
		ReadAt: "2026-11-23T20:15:00.000000Z"}
}

func TestDeadNodeDetailForms(t *testing.T) {
	f := w5Abandon.DeadNode
	if f == nil || f.MinRestarts != 5 || f.MaxRestarts != 6 {
		t.Fatalf("w5-i2 dead form %+v, want NRestarts 5..6 (M-B attempts 1 and 2)", f)
	}
	if w3cAbandon.DeadNode != nil {
		t.Fatal("the W3c shape (a record) binds a dead node form")
	}
	for _, n := range []int{5, 6} {
		d := deadDetail()
		d.NRestarts = n
		if !deadNodeDetail(d, f) {
			t.Fatalf("NRestarts=%d refused", n)
		}
	}
	for name, edit := range map[string]func(*UnitDetail){
		"NRestarts 4":            func(d *UnitDetail) { d.NRestarts = 4 },
		"NRestarts 7":            func(d *UnitDetail) { d.NRestarts = 7 },
		"NRestarts 0":            func(d *UnitDetail) { d.NRestarts = 0 },
		"Result success":         func(d *UnitDetail) { d.Result = "success" },
		"Result signal":          func(d *UnitDetail) { d.Result, d.ExecMainCode, d.ExecMainStatus = "signal", 2, 9 },
		"Result start-limit-hit": func(d *UnitDetail) { d.Result = "start-limit-hit" },
		"Result core-dump":       func(d *UnitDetail) { d.Result = "core-dump" },
		"killed (code 2)":        func(d *UnitDetail) { d.ExecMainCode = 2 },
		"dumped (code 3)":        func(d *UnitDetail) { d.ExecMainCode = 3 },
		"status 77":              func(d *UnitDetail) { d.ExecMainStatus = 77 },
		"status 0":               func(d *UnitDetail) { d.ExecMainStatus = 0 },
		"status 2":               func(d *UnitDetail) { d.ExecMainStatus = 2 },
		"no exec PID":            func(d *UnitDetail) { d.ExecMainPID = 0 },
		"no exec start":          func(d *UnitDetail) { d.ExecMainStartMonotonic = 0 },
	} {
		d := deadDetail()
		edit(&d)
		if deadNodeDetail(d, f) {
			t.Fatalf("%s accepted", name)
		}
	}
	if deadNodeDetail(deadDetail(), nil) {
		t.Fatal("accepted without a form")
	}
}

func TestDeadNodeUnitForms(t *testing.T) {
	if !deadNodeUnit(UnitState{ActiveState: "failed", SubState: "failed"}) {
		t.Fatal("failed/failed refused")
	}
	for _, u := range []UnitState{
		{ActiveState: "failed", SubState: "failed", MainPID: 7},
		{ActiveState: "active", SubState: "running", MainPID: 7},
		{ActiveState: "activating", SubState: "auto-restart"},
		{ActiveState: "activating", SubState: "start"},
		{ActiveState: "inactive", SubState: "dead"},
		{ActiveState: "failed", SubState: "auto-restart"},
		{ActiveState: "deactivating", SubState: "stop-sigterm"},
	} {
		if deadNodeUnit(u) {
			t.Fatalf("%+v accepted", u)
		}
	}
}

// TestM5NodeUnitAcceptedDeadFormOnlyInW5: m5NodeUnitAccepted admits
// failed/failed only with --revocation revoked and only for the shape that
// binds the dead form; the success path and the W3c shape keep #472's rule.
func TestM5NodeUnitAcceptedDeadFormOnlyInW5(t *testing.T) {
	dead := UnitState{ActiveState: "failed", SubState: "failed"}
	restarting := UnitState{ActiveState: "activating", SubState: "auto-restart"}
	stopped := UnitState{ActiveState: "inactive", SubState: "dead"}
	running := UnitState{ActiveState: "active", SubState: "running", MainPID: 9}
	for _, c := range []struct {
		name string
		in   *Installation
		dead bool
	}{
		{"w5-i2", InstallM5W5Abandon, true},
		{"w3c-f4", InstallM5W3cAbandon, false},
		{"success path", InstallM520261122, false},
		{"success path W2″", InstallM520261127, false},
		{"success path W2‴", InstallM520261130, false},
		{"success path W2⁗", InstallM520261204, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			useInstall(t, c.in)
			if got := m5NodeUnitAccepted(dead, true); got != c.dead {
				t.Fatalf("revoked failed/failed accepted=%v", got)
			}
			if m5NodeUnitAccepted(dead, false) {
				t.Fatal("unrevoked failed/failed accepted")
			}
			if m5NodeUnitAccepted(restarting, true) || m5NodeUnitAccepted(UnitState{ActiveState: "failed", SubState: "failed", MainPID: 3}, true) {
				t.Fatal("a restarting unit or a failed unit with a process accepted")
			}
			if !m5NodeUnitAccepted(stopped, true) || m5NodeUnitAccepted(stopped, false) || !m5NodeUnitAccepted(running, false) {
				t.Fatal("#472's rule changed")
			}
			if installUnitAccepted(NodeUnit, dead, true) != c.dead {
				t.Fatal("installUnitAccepted disagrees")
			}
		})
	}
}

func TestDeadNodeResetForms(t *testing.T) {
	planned := deadDetail()
	clean := UnitState{ActiveState: "inactive", SubState: "dead"}
	kept := planned
	kept.Result, kept.NRestarts = "success", 0
	if !deadNodeReset(clean, kept, planned) || !deadNodeReset(clean, UnitDetail{Result: "success"}, planned) {
		t.Fatal("r4's reset form refused (exec record kept, or collected)")
	}
	for name, c := range map[string]struct {
		u UnitState
		d UnitDetail
	}{
		"still failed":       {UnitState{ActiveState: "failed", SubState: "failed"}, kept},
		"running":            {UnitState{ActiveState: "active", SubState: "running", MainPID: 4}, kept},
		"restart counted":    {clean, UnitDetail{Result: "success", NRestarts: 1}},
		"failed again":       {clean, UnitDetail{Result: "exit-code", ExecMainCode: 1, ExecMainStatus: 1, ExecMainPID: 999, ExecMainStartMonotonic: 1}},
		"started since":      {clean, UnitDetail{Result: "success", ExecMainCode: 1, ExecMainStatus: 1, ExecMainPID: planned.ExecMainPID + 1, ExecMainStartMonotonic: planned.ExecMainStartMonotonic}},
		"started later":      {clean, UnitDetail{Result: "success", ExecMainCode: 1, ExecMainStatus: 1, ExecMainPID: planned.ExecMainPID, ExecMainStartMonotonic: planned.ExecMainStartMonotonic + 1}},
		"exited 0 since":     {clean, UnitDetail{Result: "success", ExecMainCode: 1, ExecMainPID: planned.ExecMainPID, ExecMainStartMonotonic: planned.ExecMainStartMonotonic}},
		"exited 77 since":    {clean, UnitDetail{Result: "success", ExecMainCode: 1, ExecMainStatus: 77, ExecMainPID: 5, ExecMainStartMonotonic: 5}},
		"half-collected PID": {clean, UnitDetail{Result: "success", ExecMainPID: 5}},
	} {
		if deadNodeReset(c.u, c.d, planned) {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestCheckDeadNodeEvidence(t *testing.T) {
	useInstall(t, InstallM5W5Abandon)
	a := m5Abandon()
	if err := checkDeadNodeEvidence(deadEvidence(), a); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		edit func(*DeadNodeEvidence)
		want string
	}{
		{"revoked_at missing", func(e *DeadNodeEvidence) { e.RevokedAt = "" }, "revoked_at not set"},
		{"state Validating", func(e *DeadNodeEvidence) { e.State = "Validating" }, "not revoked"},
		{"another node", func(e *DeadNodeEvidence) { e.ID = strings.Repeat("0", 32) }, "another node"},
		{"cert not expired", func(e *DeadNodeEvidence) { e.CertExpired = false }, "has not expired"},
		{"cert expiry missing", func(e *DeadNodeEvidence) { e.CertNotAfter = "" }, "has not expired"},
		{"a later certificate valid", func(e *DeadNodeEvidence) { e.Unexpired = 1 }, "has not expired"},
		{"a listed certificate valid", func(e *DeadNodeEvidence) { e.Certificates[0].Expired = false }, "has not expired"},
		{"a certificate without expiry", func(e *DeadNodeEvidence) { e.Certificates[1].NotAfter = "" }, "has not expired"},
		{"no certificate", func(e *DeadNodeEvidence) { e.Certificates = nil }, "has not expired"},
		{"current certificate not listed", func(e *DeadNodeEvidence) { e.CertFingerprint = strings.Repeat("ef", 32) }, "not among"},
		{"open recovery ticket", func(e *DeadNodeEvidence) { e.RecoveriesOpen = 1 }, "recovery ticket"},
		{"no read time", func(e *DeadNodeEvidence) { e.ReadAt = "" }, "read time"},
	} {
		ev := deadEvidence()
		ev.Certificates = append([]DeadNodeCertificate(nil), ev.Certificates...)
		c.edit(&ev)
		if err := checkDeadNodeEvidence(ev, a); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: %v (want %q)", c.name, err, c.want)
		}
	}
	for name, in := range map[string]*Installation{"w3c-f4": InstallM5W3cAbandon, "success path": InstallM520261122, "success path W2″": InstallM520261127, "success path W2‴": InstallM520261130, "success path W2⁗": InstallM520261204} {
		useInstall(t, in)
		if err := checkDeadNodeEvidence(deadEvidence(), m5Abandon()); err == nil || !strings.Contains(err.Error(), "no dead node form") {
			t.Fatalf("%s accepted the evidence: %v", name, err)
		}
	}
}

func TestDeadNodeQueryBindsTheNode(t *testing.T) {
	useInstall(t, InstallM5W5Abandon)
	q, err := deadNodeSQL()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"READ ONLY", "WHERE n.id='4f11d9de8b85b2f0cf620a6014facd66'", "c.not_after<=clock_timestamp()", "n.cert_not_after<=clock_timestamp()", "node_certificate_recoveries"} {
		if !strings.Contains(q, s) {
			t.Fatalf("query lacks %q", s)
		}
	}
	for _, w := range []string{"INSERT", "UPDATE", "DELETE", "now()"} {
		if strings.Contains(strings.ToUpper(q), strings.ToUpper(w)) {
			t.Fatalf("query contains %q", w)
		}
	}
	prev := ReservedNodeID
	t.Cleanup(func() { ReservedNodeID = prev })
	ReservedNodeID = "4f11d9de8b85b2f0cf620a6014facd6'"
	if _, err := deadNodeSQL(); err == nil {
		t.Fatal("a quoted node ID reached the query")
	}
}

func TestDeadNodeDescribedOnlyForW5(t *testing.T) {
	useInstall(t, InstallM5W5Abandon)
	l := deadNodeDescription()
	if !strings.Contains(l, "ABANDON w5-i2 dead node form") || !strings.Contains(l, "NRestarts 5..6") || !strings.Contains(l, "no revoked.json") {
		t.Fatalf("description %q", l)
	}
	useInstall(t, InstallM5W3cAbandon)
	if deadNodeDescription() != "" {
		t.Fatal("w3c-f4 describes a dead form")
	}
}
