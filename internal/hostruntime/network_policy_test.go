package hostruntime

import (
	"strings"
	"testing"
)

func TestReservedNetworkOverlap(t *testing.T) {
	for _, route := range []string{"10.0.0.0/8", "10.250.0.0/30", "10.251.0.1/32", "10.250.0.2", "nonsense"} {
		if validateNetworkRoute(route) == nil {
			t.Fatal("accepted conflicting route", route)
		}
	}
	for _, route := range []string{"default", "0.0.0.0/0", "192.168.122.0/24", "::/0"} {
		if e := validateNetworkRoute(route); e != nil {
			t.Fatal(route, e)
		}
	}
}
func TestNetworkPolicyScopesOuterTraffic(t *testing.T) {
	outer := networkPolicy("acsm_test", "acotest", "eth0", true, testGuestLimits)
	inner := networkPolicy("acsm_test", "tap0", "acitest", false, testGuestLimits)
	for _, fragment := range []string{`iifname "acotest" counter name host_drops drop`, `iifname "acotest" counter name other_drops drop`, `oifname "acotest" ip daddr 10.250.0.2 ct state established,related accept`, `ip daddr @denied4 counter name private_drops drop`} {
		if !strings.Contains(outer, fragment) {
			t.Fatal("missing scoped guard", fragment)
		}
	}
	if !strings.Contains(inner, "ether saddr != 06:00:0a:fa:00:02") || !strings.Contains(inner, "policy drop") {
		t.Fatal("namespace does not fail closed")
	}
	if strings.Contains(inner, "masquerade") {
		t.Fatal("namespace should not perform outer NAT")
	}
}
func TestPartialNetworkEvidenceNeverPasses(t *testing.T) {
	var n *NetworkEvidence
	if n.Passed() {
		t.Fatal("nil passed")
	}
	n = &NetworkEvidence{Mode: "restricted_ipv4_egress", DNS: true, HTTP: true}
	if n.Passed() {
		t.Fatal("positive probes alone passed")
	}
}
