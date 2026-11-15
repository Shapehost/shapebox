//go:build linux

package guestprotocol

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Opt-in only. unshare execs the test binary, so every Go runtime thread starts
// inside the new anonymous namespace. Never call setns/unshare from a Go thread.
// Resolver hooks deliberately exclude filesystem DNS publication from this proof.
func TestNetworkRebindRealNamespace(t *testing.T) {
	if os.Getenv("AGENTS_CLOUD_TEST_NETWORK_NAMESPACE") != "1" {
		t.Skip("opt-in isolated kernel namespace test")
	}
	if os.Geteuid() != 0 {
		t.Fatal("opt-in namespace test requires root")
	}
	const childKey = "AGENTS_CLOUD_NETWORK_NAMESPACE_PARENT"
	parent := os.Getenv(childKey)
	if parent == "" {
		current, e := os.Readlink("/proc/self/ns/net")
		if e != nil {
			t.Fatal(e)
		}
		binary, e := os.Executable()
		if e != nil {
			t.Fatal(e)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, "/usr/bin/unshare", "--net", "--", binary, "-test.run=^TestNetworkRebindRealNamespace$", "-test.v", "-test.timeout=25s")
		command.Env = append(os.Environ(), childKey+"="+current)
		raw, e := command.CombinedOutput()
		if e != nil {
			t.Fatalf("isolated namespace child: %v\n%s", e, raw)
		}
		t.Logf("isolated kernel child:\n%s", raw)
		return
	}
	current, e := os.Readlink("/proc/self/ns/net")
	if e != nil || current == parent {
		t.Fatal("child did not enter a distinct network namespace")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	run := func(binary string, args ...string) []byte {
		t.Helper()
		raw, e := networkCommand(ctx, binary, args...)
		if e != nil {
			t.Fatalf("kernel command %s %v: %v", binary, args, e)
		}
		return raw
	}
	ip := func(args ...string) []byte { return run("/usr/sbin/ip", args...) }
	var links []struct {
		Name string `json:"ifname"`
	}
	if json.Unmarshal(ip("-j", "link", "show"), &links) != nil || len(links) != 1 || links[0].Name != "lo" {
		t.Fatal("fresh namespace must contain only lo before mutation")
	}
	q := rebindFixture()
	for _, name := range []string{"eth0", "peer0"} {
		ip("link", "add", name, "type", "dummy")
		run("/usr/sbin/sysctl", "-q", "-w", "net.ipv6.conf."+name+".disable_ipv6=1")
	}
	ip("link", "set", "dev", "eth0", "address", q.SourceConfig.MAC)
	ip("address", "add", q.SourceConfig.GuestCIDR, "dev", "eth0")
	ip("link", "set", "dev", "eth0", "up")
	ip("route", "add", "default", "via", q.SourceConfig.Gateway, "dev", "eth0")
	ip("neigh", "replace", q.SourceConfig.Gateway, "lladdr", q.SourceConfig.GatewayMAC, "nud", "permanent", "dev", "eth0")
	ip("link", "set", "dev", "peer0", "address", "02:00:00:00:99:01")
	ip("address", "add", "192.0.2.1/24", "dev", "peer0")
	ip("link", "set", "dev", "peer0", "up")
	ip("neigh", "replace", "192.0.2.2", "lladdr", "02:00:00:00:99:02", "nud", "permanent", "dev", "peer0")
	peerSnapshot := func() [][]byte {
		return [][]byte{ip("-j", "address", "show", "dev", "peer0"), ip("-j", "-4", "route", "show", "table", "all", "dev", "peer0"), ip("-j", "-4", "neigh", "show", "dev", "peer0")}
	}
	beforePeer := peerSnapshot()
	backend := newLinuxNetworkBackend()
	dnsWrites := 0
	mutations := 0
	backend.readDNS = func() (string, error) { return "1.1.1.1", nil }
	backend.writeDNS = func() error { dnsWrites++; return nil }
	backend.run = func(ctx context.Context, binary string, args ...string) ([]byte, error) {
		if len(args) == 0 || args[0] != "-j" {
			mutations++
		}
		// Diagnostics are limited to this disposable fixture's fixed commands and
		// addresses. Capture the first execution, never replay a failed mutation.
		command := exec.CommandContext(ctx, binary, args...)
		command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
		command.WaitDelay = time.Second
		var stdout, stderr boundedNetworkOutput
		command.Stdout, command.Stderr = &stdout, &stderr
		err := command.Run()
		if err != nil || stdout.overflow || stderr.overflow {
			t.Logf("kernel command failure binary=%s args=%q error=%v stdout=%s stderr=%s", binary, args, err, stdout.Bytes(), stderr.Bytes())
			return nil, errNetworkState
		}
		return stdout.Bytes(), nil
	}
	source, e := backend.Observe(ctx)
	if e != nil || !source.matches(q.SourceConfig) {
		t.Fatalf("real source readback: %+v %v", source, e)
	}
	coordinator := newNetworkCoordinator(q.GuestBootID, q.AgentEpoch, backend)
	receipt, code := coordinator.rebind(ctx, q)
	if code != "" || receipt == nil || receipt.ValidateFor(q) != nil {
		for _, args := range [][]string{
			{"-j", "address", "show", "dev", "eth0"},
			{"-j", "-4", "route", "show", "table", "all", "dev", "eth0"},
			{"-j", "-4", "neigh", "show", "dev", "eth0"},
		} {
			raw, err := networkCommand(ctx, "/usr/sbin/ip", args...)
			t.Logf("post-failure observation args=%q result=%s error=%v", args, raw, err)
		}
		ipv6, ipv6Error := readNetworkIPv6()
		t.Logf("post-failure injected DNS writes=%d IPv6-disabled=%v error=%v", dnsWrites, ipv6, ipv6Error)
		t.Fatalf("real kernel rebind failed: %s receipt=%+v", code, receipt)
	}
	if receipt.Observed.IfIndex != source.IfIndex || dnsWrites != 1 {
		t.Fatal("interface identity or injected resolver publication mismatch")
	}
	target, e := backend.Observe(ctx)
	if e != nil || !target.matches(q.TargetConfig) {
		t.Fatalf("real target readback: %+v %v", target, e)
	}
	// These inventory checks explicitly retain evidence that the previous default,
	// connected subnet and permanent neighbor did not survive the transition.
	routes := ip("-j", "-4", "route", "show", "table", "all", "dev", "eth0")
	neighbors := ip("-j", "-4", "neigh", "show", "dev", "eth0")
	if bytes.Contains(routes, []byte(q.SourceConfig.Gateway)) || bytes.Contains(routes, []byte("10.252.0.4/30")) || bytes.Contains(neighbors, []byte(q.SourceConfig.GatewayMAC)) || bytes.Contains(neighbors, []byte(q.SourceConfig.Gateway)) {
		t.Fatal("stale source routes or permanent neighbor survived")
	}
	for i, after := range peerSnapshot() {
		if !bytes.Equal(beforePeer[i], after) {
			t.Fatalf("peer inventory %d changed: before=%s after=%s", i, beforePeer[i], after)
		}
	}
	beforeMutations := mutations
	replay, code := coordinator.rebind(ctx, q)
	if code != "" || replay == nil || *replay != *receipt || mutations != beforeMutations || dnsWrites != 1 {
		t.Fatal("completed kernel replay changed state")
	}
	// Confirm only the explicitly created interfaces exist; namespace destruction
	// on child exit performs cleanup without touching parent interfaces or files.
	links = nil
	if json.Unmarshal(ip("-j", "link", "show"), &links) != nil || len(links) != 3 {
		t.Fatal("unexpected interface inventory")
	}
	for _, l := range links {
		if !strings.Contains("|lo|eth0|peer0|", "|"+l.Name+"|") {
			t.Fatal("unexpected interface")
		}
	}
	t.Log("real kernel slot 1 -> 2, MAC/default/permanent ARP replacement, unchanged peer and readonly replay passed; DNS filesystem and packet delivery not tested")
}
