package main

import (
	"bytes"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/metrics/rulecheck"
)

// The checked-in alert rules may reference only metrics and labels the node
// agent registers, so a renamed family fails here instead of silently
// disabling an alert (OPS-04). Selectors are also matched against the
// exposition of a freshly started agent after one observation: a counter an
// increase() rule watches must already be exported at 0, or the first event
// after a restart is never seen.
func TestNodeAgentAlertRules(t *testing.T) {
	m, err := newNodeMetrics()
	if err != nil {
		t.Fatal(err)
	}
	m.volumes = map[string]string{}
	for _, v := range filesystemVolumes {
		m.volumes[v] = t.TempDir()
	}
	m.observe(fakeNodeSource{notAfter: time.Now().Add(time.Hour), journalKnown: true})
	var b bytes.Buffer
	if _, err := m.registry.WriteTo(&b); err != nil {
		t.Fatal(err)
	}
	n, problems, err := rulecheck.CheckFile("../../packaging/prometheus/node-agent-alerts.yml", m.registry.Families(), rulecheck.Options{Component: "node-agent", Job: "agents-cloud-node-agent", RepoRoot: "../..", Exposition: b.Bytes()})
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
