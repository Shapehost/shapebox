package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/machines"
	"github.com/ccycv/agents-cloud/internal/metrics"
	"github.com/ccycv/agents-cloud/internal/metrics/rulecheck"
)

// The checked-in alert rules may reference only metrics and labels the
// control plane registers, so a renamed family fails here instead of
// silently disabling an alert (OPS-04). Selectors are also matched against
// the exposition after one snapshot with every bounded label value and one
// 5xx answer, so a drifted label value fails too.
func TestControlPlaneAlertRules(t *testing.T) {
	m, exposition := exercisedControlPlaneMetrics(t)
	n, problems, err := rulecheck.CheckFile("../../packaging/prometheus/control-plane-alerts.yml", m.registry.Families(), rulecheck.Options{Component: "control-plane", Job: "agents-cloud-control-plane", RepoRoot: "../..", Exposition: exposition})
	if err != nil {
		t.Fatal(err)
	}
	if n < 10 {
		t.Fatalf("only %d control-plane alert rules parsed", n)
	}
	for _, p := range problems {
		t.Error(p)
	}
}

// The control-plane dashboard may query only families and labels the control
// plane registers, with label values its exposition carries, and must chart
// every family it registers (OPS-04).
func TestControlPlaneDashboard(t *testing.T) {
	m, exposition := exercisedControlPlaneMetrics(t)
	checkDashboard(t, "../../packaging/grafana/control-plane.json", m.registry.Families(), rulecheck.DashboardOptions{Job: "agents-cloud-control-plane", Exposition: exposition})
}

func checkDashboard(t *testing.T, path string, families []metrics.FamilyInfo, o rulecheck.DashboardOptions) {
	t.Helper()
	s, problems, err := rulecheck.CheckDashboardFile(path, families, o)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Error(p)
	}
	if s.Panels < 10 {
		t.Fatalf("only %d panels", s.Panels)
	}
	for _, f := range families {
		if !s.Families[f.Name] {
			t.Errorf("family %s has no panel", f.Name)
		}
	}
}

// exercisedControlPlaneMetrics returns the control-plane metrics after one
// snapshot with every bounded label value and one 5xx answer, and their
// exposition.
func exercisedControlPlaneMetrics(t *testing.T) (*controlPlaneMetrics, []byte) {
	t.Helper()
	m, err := newControlPlaneMetrics()
	if err != nil {
		t.Fatal(err)
	}
	states := func(values []string) (out []machines.StateCount) {
		for _, v := range values {
			out = append(out, machines.StateCount{State: v})
		}
		return out
	}
	var nodes []machines.NodeStateCount
	for _, st := range machines.NodeStates {
		nodes = append(nodes, machines.NodeStateCount{State: st})
	}
	var holds, revoked []machines.HoldCount
	for _, k := range machines.HoldKinds {
		holds = append(holds, machines.HoldCount{Kind: k})
	}
	for _, k := range machines.RevokedNodeHoldKinds {
		revoked = append(revoked, machines.HoldCount{Kind: k})
	}
	var tables []machines.TableSize
	for _, name := range machines.RetentionTables {
		rows, age := 1.0, 1.0
		tables = append(tables, machines.TableSize{Table: name, Bytes: 8192, RowsEstimated: &rows, StatsAgeSeconds: &age})
	}
	m.apply(machines.ObservabilityCounts{Nodes: nodes, Holds: holds, HoldsRevokedNode: revoked, Tables: tables,
		Machines: states(machines.MachineStates), Checkpoints: states(machines.CheckpointStates), Snapshots: states(machines.SnapshotStates), Sessions: states(machines.SessionKinds),
		NodesHostStack: states(machines.HostStackStates), NodesSecurityEpoch: states(machines.SecurityEpochStates), CheckpointResumeFailuresRecent: states(machines.ResumeFailureClasses),
		PublicationTombstonesStranded: states(machines.PublicationStrandedReasons), PublicationCancellationsRefused: states(machines.PublicationCancellationRefusalReasons),
		PublicationRestoreTerminalFailuresRecent: states(machines.PublicationRestoreTerminalClasses)}, time.Now())
	m.authority.setRotationPhase("steady")
	h := m.http.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusInternalServerError) }))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/v1/projects", nil))
	var b bytes.Buffer
	if _, err := m.registry.WriteTo(&b); err != nil {
		t.Fatal(err)
	}
	return m, b.Bytes()
}
