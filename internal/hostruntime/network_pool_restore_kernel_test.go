//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// This opt-in test creates only a fresh anonymous network namespace. It never
// touches the caller's links/routes, named namespaces, firewall or sysctls.
func TestRestoreRouteKernelOrdering(t *testing.T) {
	if os.Getenv("AGENTS_CLOUD_ROUTE_KERNEL_TEST") != "1" {
		t.Skip("explicit isolated kernel test opt-in required")
	}
	if os.Geteuid() != 0 {
		t.Fatal("kernel test requires root in isolated runner")
	}
	namespace := func() string {
		var s syscall.Stat_t
		if e := syscall.Stat("/proc/self/ns/net", &s); e != nil {
			t.Fatal(e)
		}
		return fmt.Sprintf("%d:%d", s.Dev, s.Ino)
	}
	if os.Getenv("AGENTS_CLOUD_ROUTE_KERNEL_CHILD") != "1" {
		executable, e := os.Executable()
		if e != nil {
			t.Fatal(e)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, "/usr/bin/unshare", "--net", "--", executable, "-test.run=^TestRestoreRouteKernelOrdering$", "-test.v", "-test.timeout=25s")
		command.Env = append(os.Environ(), "AGENTS_CLOUD_ROUTE_KERNEL_CHILD=1", "AGENTS_CLOUD_ROUTE_PARENT_NS="+namespace())
		output, e := command.CombinedOutput()
		if e != nil {
			t.Fatalf("isolated kernel child failed: %v\n%s", e, output)
		}
		t.Logf("isolated kernel child:\n%s", output)
		return
	}
	parent := os.Getenv("AGENTS_CLOUD_ROUTE_PARENT_NS")
	if parent == "" || namespace() == parent {
		t.Fatal("child network namespace isolation missing")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	run := func(ctx context.Context, input, binary string, args ...string) ([]byte, error) {
		command := exec.CommandContext(ctx, binary, args...)
		command.Stdin = strings.NewReader(input)
		return command.CombinedOutput()
	}
	ip := func(args ...string) {
		if raw, e := run(ctx, "", "/usr/sbin/ip", args...); e != nil {
			t.Fatalf("owned namespace ip: %v %s", e, raw)
		}
	}
	n := &PersistentNetwork{claim: poolClaim{ID: strings.Repeat("e", 32), Slot: 1}, net: &smokeNetwork{outer: "acrtouter", inner: "acrtinner", executor: run}}
	a := persistentPoolAddresses(n.claim.Slot)
	ip("link", "add", n.net.outer, "type", "veth", "peer", "name", n.net.inner)
	ip("link", "set", n.net.outer, "alias", "agents-cloud:"+n.claim.ID)
	ip("address", "add", a.HostIP+"/30", "dev", n.net.outer)
	ip("address", "add", a.PeerIP+"/30", "dev", n.net.inner)
	ip("link", "set", n.net.inner, "up")
	host, e := n.hostLink(ctx, n.net.outer)
	if e != nil || host == nil || linkUp(*host) {
		t.Fatalf("closed initial gate: %v", e)
	}
	n.claim.HostIfIndex = host.Index
	// Reproduce the original ordering failure on the actual kernel before using
	// the corrected production activation helper.
	if _, e = run(ctx, "", "/usr/sbin/ip", "route", "add", a.GuestSubnet, "via", a.PeerIP, "dev", n.net.outer); e == nil {
		t.Fatal("kernel unexpectedly allowed gateway route through DOWN device")
	}
	count := func() int {
		raw, e := run(ctx, "", "/usr/sbin/ip", "-j", "-4", "route", "show", "table", "all")
		if e != nil {
			t.Fatal(e)
		}
		var routes []poolRoute
		if json.Unmarshal(raw, &routes) != nil {
			t.Fatal("invalid route observation")
		}
		found := 0
		for _, r := range routes {
			if r.Destination == a.GuestSubnet {
				if r.Dev != n.net.outer || r.Gateway != a.PeerIP {
					t.Fatal("foreign guest route")
				}
				found++
			}
		}
		return found
	}
	if count() != 0 {
		t.Fatal("closed gate has guest route")
	}
	if e = n.openRestoreGate(ctx); e != nil {
		t.Fatalf("corrected production route ordering: %v", e)
	}
	if count() != 1 {
		t.Fatal("active exact route missing")
	}
	if e = n.closeRestoreGate(ctx); e != nil {
		t.Fatalf("close owned route: %v", e)
	}
	host, e = n.hostLink(ctx, n.net.outer)
	if e != nil || host == nil || linkUp(*host) || count() != 0 {
		t.Fatal("closed gate or route absence not proven")
	}
	// A successful route syscall with a lost reply must also be closable without
	// touching unrelated links or removing the durable activation intent.
	n.net.executor = func(c context.Context, input, binary string, args ...string) ([]byte, error) {
		raw, e := run(c, input, binary, args...)
		if e == nil && len(args) > 1 && args[0] == "route" && args[1] == "add" {
			return nil, errors.New("injected lost route reply")
		}
		return raw, e
	}
	if e = n.openRestoreGate(ctx); e == nil {
		t.Fatal("lost route reply not exercised")
	}
	n.net.executor = run
	if e = n.closeRestoreGate(ctx); e != nil {
		t.Fatalf("close ambiguous route: %v", e)
	}
	host, e = n.hostLink(ctx, n.net.outer)
	if e != nil || host == nil || linkUp(*host) || count() != 0 {
		t.Fatal("ambiguous route cleanup not closed")
	}
}
