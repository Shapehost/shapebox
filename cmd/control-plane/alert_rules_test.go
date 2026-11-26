package main

import (
	"testing"

	"github.com/ccycv/agents-cloud/internal/metrics/rulecheck"
)

// The checked-in alert rules may reference only metrics and labels the
// control plane registers, so a renamed family fails here instead of
// silently disabling an alert (OPS-04).
func TestControlPlaneAlertRules(t *testing.T) {
	m, err := newControlPlaneMetrics()
	if err != nil {
		t.Fatal(err)
	}
	n, problems, err := rulecheck.CheckFile("../../packaging/prometheus/control-plane-alerts.yml", m.registry.Families(), rulecheck.Options{Component: "control-plane", Job: "agents-cloud-control-plane", RepoRoot: "../.."})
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
