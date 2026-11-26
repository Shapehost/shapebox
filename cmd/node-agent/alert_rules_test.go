package main

import (
	"bytes"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/metrics/rulecheck"
	"github.com/ccycv/agents-cloud/internal/snapshotstore"
)

// The checked-in alert rules may reference only metrics and labels the node
// agent registers, so a renamed family fails here instead of silently
// disabling an alert (OPS-04). Selectors are also matched against the
// exposition of a freshly started agent after one observation: a counter an
// increase() rule watches must already be exported at 0, or the first event
// after a restart is never seen.
func TestNodeAgentAlertRules(t *testing.T) {
	m, exposition := exercisedNodeMetrics(t)
	n, problems, err := rulecheck.CheckFile("../../packaging/prometheus/node-agent-alerts.yml", m.registry.Families(), rulecheck.Options{Component: "node-agent", Job: "agents-cloud-node-agent", RepoRoot: "../..", Exposition: exposition})
	if err != nil {
		t.Fatal(err)
	}
	if n < 10 {
		t.Fatalf("only %d node-agent alert rules parsed", n)
	}
	for _, p := range problems {
		t.Error(p)
	}
}

// The node-agent and helper dashboard may query only families and labels the
// node agent registers, with label values its exposition carries, and must
// chart every family it registers (OPS-04).
func TestNodeAgentDashboard(t *testing.T) {
	m, exposition := exercisedNodeMetrics(t)
	families := m.registry.Families()
	s, problems, err := rulecheck.CheckDashboardFile("../../packaging/grafana/node-agent.json", families, rulecheck.DashboardOptions{Job: "agents-cloud-node-agent", Exposition: exposition})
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

// exercisedNodeMetrics returns a freshly started agent's metrics after one
// observation, and their exposition.
func exercisedNodeMetrics(t *testing.T) (*nodeMetrics, []byte) {
	t.Helper()
	m, err := newNodeMetrics()
	if err != nil {
		t.Fatal(err)
	}
	m.volumes = map[string]string{}
	for _, v := range filesystemVolumes {
		m.volumes[v] = t.TempDir()
	}
	m.observe(fakeNodeSource{notAfter: time.Now().Add(time.Hour), journalKnown: true})
	// One bucket check (publication_bucket_check), so both controls are exported.
	m.observeBucketProtection(snapshotstore.BucketProtection{Versioning: snapshotstore.ProtectionEnabled, ObjectLock: snapshotstore.ProtectionNotEnabled})
	var b bytes.Buffer
	if _, err := m.registry.WriteTo(&b); err != nil {
		t.Fatal(err)
	}
	return m, b.Bytes()
}
