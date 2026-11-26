package main

import (
	"testing"

	"github.com/ccycv/agents-cloud/internal/metrics/rulecheck"
)

// The checked-in alert rules may reference only metrics and labels the node
// agent registers, so a renamed family fails here instead of silently
// disabling an alert (OPS-04).
func TestNodeAgentAlertRules(t *testing.T) {
	m, err := newNodeMetrics()
	if err != nil {
		t.Fatal(err)
	}
	n, problems, err := rulecheck.CheckFile("../../packaging/prometheus/node-agent-alerts.yml", m.registry.Families(), rulecheck.Options{Component: "node-agent", Job: "agents-cloud-node-agent", RepoRoot: "../.."})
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
