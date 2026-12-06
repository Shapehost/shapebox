package main

import (
	"os"
	"strings"
	"testing"
)

// OPS-05 K2b: agents_cloud_node_ca_rotation_phase is one series per phase,
// 1 for the current phase, and no series before the phase is known.
func TestNodeCARotationPhaseGauge(t *testing.T) {
	m, err := newControlPlaneMetrics()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(scrape(t, m), "agents_cloud_node_ca_rotation_phase{") {
		t.Fatal("phase series before the phase is known")
	}
	for _, phase := range []string{"steady", "staged", "cut_over"} {
		m.authority.setRotationPhase(phase)
		values := exposition(t, m)
		for _, p := range []string{"steady", "staged", "cut_over"} {
			want := 0.0
			if p == phase {
				want = 1
			}
			if got := gaugeValue(t, values, `agents_cloud_node_ca_rotation_phase{phase="`+p+`"}`); got != want {
				t.Fatalf("phase %s: %s=%v", phase, p, got)
			}
		}
	}
	m.authority.setRotationPhase("unknown")
	for k, v := range exposition(t, m) {
		if strings.HasPrefix(k, "agents_cloud_node_ca_rotation_phase{") && v != 0 {
			t.Fatalf("unknown phase left %s=%v", k, v)
		}
	}
}

// run() refuses to start on a retired node CA and hands the loaded trust set
// and the phase gauge to the enrollment store (OPS-05 K2b). The startup
// check itself is TestStartupRefusesRetiredNodeCAInEitherSlot.
func TestRunWiresNodeCARotation(t *testing.T) {
	raw, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	start := strings.Index(src, "\nfunc run(")
	if start < 0 {
		t.Fatal("run() not found")
	}
	src = src[start:]
	pos := 0
	for _, want := range []string{
		"nodeStore = enrollment.NewStore(db, nodeTrust.Issuer())",
		"rotationTrust, phase, e := nodeCARotationStartup(rotationCtx, db, nodeTrust)",
		"if e != nil {\n\t\t\treturn e\n\t\t}",
		"nodeStore.SetNodeCATrust(rotationTrust)",
		"nodeCAPhase = phase",
		"httpapi.NewWithMachines(",
		"observability.authority.setRotationPhase(nodeCAPhase)",
		"nodeStore.OnNodeCARotationPhase(observability.authority.setRotationPhase)",
		"net.Listen(\"tcp\", cfg.Listen)",
	} {
		i := strings.Index(src[pos:], want)
		if i < 0 {
			t.Fatalf("run() does not contain, in order: %q", want)
		}
		pos += i + len(want)
	}
}
