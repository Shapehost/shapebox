//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// M7-03 kernel enforcement of the generated pool policy against a hostile guest.
//
// Opt-in only (AGENTS_CLOUD_NFT_KERNEL_TEST=1, root, nft and ip binaries). The
// parent re-executes the test binary in fresh mount and network namespaces, so
// every named namespace, link, route, sysctl and nftables table created here
// lives only inside that private child and disappears with it. It never touches
// the caller's network namespace or firewall. Run it in a disposable privileged
// container, not on a lab or production host.
//
// Topology (all namespaces private to the child):
//
//	G1 eth0 ─ tap0 V1 aci1 ─ aco1 ┐
//	                               H acupl ─ wan0 W (1.1.1.1, 8.8.8.8, 93.184.216.34)
//	G2 eth0 ─ tap0 V2 aci2 ─ aco2 ┘
//
// G is the hostile guest, V the per-VM namespace with poolPolicy(..., false),
// H the host with every slot's poolPolicy(..., true) and W stands in for the
// Internet, including a routed 169.254.169.254 metadata stand-in as on a cloud
// VM where the metadata service sits beyond the uplink.
func TestPoolPolicyKernelHostileGuest(t *testing.T) {
	if os.Getenv("AGENTS_CLOUD_NFT_KERNEL_TEST") != "1" {
		t.Skip("explicit isolated nftables kernel test opt-in required")
	}
	if os.Geteuid() != 0 {
		t.Fatal("kernel test requires root in a disposable runner")
	}
	if os.Getenv("AGENTS_CLOUD_NFT_KERNEL_CHILD") != "1" {
		executable, e := os.Executable()
		if e != nil {
			t.Fatal(e)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, executable, "-test.run=^TestPoolPolicyKernelHostileGuest$", "-test.v", "-test.count=1")
		cmd.Env = append(os.Environ(), "AGENTS_CLOUD_NFT_KERNEL_CHILD=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{Unshareflags: syscall.CLONE_NEWNS | syscall.CLONE_NEWNET, Pdeathsig: syscall.SIGKILL}
		out, e := cmd.CombinedOutput()
		t.Log(string(out))
		if e != nil || !strings.Contains(string(out), "--- PASS: TestPoolPolicyKernelHostileGuest") {
			t.Fatal("isolated child failed", e)
		}
		return
	}
	k := newKernelLab(t)
	slots := []int{1, 2}
	for _, slot := range slots {
		k.guest(slot)
	}
	k.internet()
	for _, slot := range slots {
		a := persistentPoolAddresses(slot)
		k.nft(k.vm(slot), poolNamespacePolicy("acpn_test", k.inner(slot), a, testGuestLimits))
		k.nft("", poolPolicy(fmt.Sprintf("acph_%d", slot), k.outer(slot), "acupl", true, a, testGuestLimits))
	}
	g1, g2 := persistentPoolAddresses(1), persistentPoolAddresses(2)
	// SEC-59: the deny-probe table loads beside the claim policy and lists
	// in exactly the shape Close and recovery accept. A control flow to an
	// allowed destination shows its "after" chain counts what gets through.
	probeFlows := append(denyProbeFlows(poolDenyProbeAddresses(1)), denyProbeFlow{"allowed-control", "forward", -20, []denyProbeMatch{{"meta", "iifname", "tap0"}, {"ip", "saddr", g1.GuestIP}, {"ip", "daddr", "93.184.216.34"}, {"tcp", "dport", 443}}})
	k.nft(k.vm(1), denyProbeTableText(probeFlows))
	if listing := k.exec(k.vm(1), k.nftBin, "-j", "list", "table", "inet", denyProbeTable); validateDenyProbeTable([]byte(listing), probeFlows) != nil {
		t.Fatalf("kernel listing of the deny-probe table differs from its expected shape:\n%s\nwant objects:\n%s", listing, strings.Join(denyProbeTableObjects(probeFlows), "\n"))
	}
	ownFlow := func(id string, passes bool) {
		t.Helper()
		before, after := k.probeCounter("V1", denyProbeCounter(id, "before")), k.probeCounter("V1", denyProbeCounter(id, "after"))
		if before == 0 || (after > 0) != passes {
			t.Fatalf("deny-probe flow %s: before=%d after=%d", id, before, after)
		}
	}
	listen := map[string][]string{
		"W":  {"1.1.1.1:53", "8.8.8.8:53", "93.184.216.34:80", "93.184.216.34:443", "93.184.216.34:22", "169.254.169.254:80", "100.100.100.200:80", "10.0.0.1:443"},
		"H":  {g1.HostIP + ":443", "192.0.2.1:443"},
		"G2": {g2.GuestIP + ":443"},
		"V1": {g1.Gateway + ":80", g1.Gateway + ":53", "[2001:db8::1]:443"},
	}
	for ns, addrs := range listen {
		for _, addr := range addrs {
			k.serve(k.ns(ns), addr)
		}
	}

	// Intended egress works: the policy is not vacuously closed.
	k.expect(t, "G1", "tcp", "", "93.184.216.34:443", true)
	k.expect(t, "G1", "tcp", "", "93.184.216.34:80", true)
	k.expect(t, "G1", "udp", "", "1.1.1.1:53", true)
	k.expect(t, "G1", "tcp", "", "1.1.1.1:53", true)

	// Destination denial.
	for _, c := range []struct{ network, addr string }{
		{"tcp", "93.184.216.34:22"},   // non-web port
		{"udp", "8.8.8.8:53"},         // other resolver
		{"tcp", "8.8.8.8:53"},         // other resolver over TCP
		{"tcp", "169.254.169.254:80"}, // routed metadata beyond the uplink
		{"tcp", "100.100.100.200:80"}, // routed CGNAT-range metadata
		{"tcp", "10.0.0.1:443"},       // routed RFC1918 neighbour
		{"tcp", g1.HostIP + ":443"},   // host transit address
		{"tcp", "192.0.2.1:443"},      // host uplink address
		{"tcp", g1.Gateway + ":80"},   // own gateway (VM namespace)
		{"udp", g1.Gateway + ":53"},   // own gateway DNS
		{"tcp", g2.GuestIP + ":443"},  // another tenant
		{"tcp", "1.1.1.1:22"},         // SEC-59 port-deny flow
		{"tcp", g1.Gateway + ":22"},   // SEC-59 gateway-deny flow
	} {
		k.expect(t, "G1", c.network, "", c.addr, false)
	}
	for _, id := range []string{"private-deny", "metadata-deny", "gateway-deny", "port-deny", "inter-vm-deny"} {
		ownFlow(id, false)
	}
	ownFlow("allowed-control", true)
	if k.counter("V1", "host_drops") == 0 || k.counter("V1", "private_drops") == 0 || k.counter("V1", "other_drops") == 0 {
		t.Fatal("destination refusals did not register policy counters")
	}

	// SEC-06 ARP guard: the intended egress above resolved the gateway through
	// it; hostile ARP is dropped before the VM namespace learns anything.
	k.expectARPGuard(t, g1, g2)
	// Pin the gateway neighbour as the production spoof probes do
	// (poolGatewayNeighbor): a guest using a forged source can no longer
	// resolve the gateway, and the checks below concern the forged IPv4
	// packet itself.
	gatewayMAC := k.linkMAC("V1", "tap0")
	pinGateway := func() {
		k.run("G1", "ip", "neigh", "replace", g1.Gateway, "lladdr", gatewayMAC, "dev", "eth0", "nud", "permanent")
	}
	pinGateway()

	// Source IP spoofing: G1 claims tenant 2's address and the host's address.
	for _, spoof := range []string{g2.GuestIP, g1.HostIP} {
		k.run("G1", "ip", "address", "add", spoof+"/32", "dev", "eth0")
		k.expect(t, "G1", "tcp", spoof, "93.184.216.34:443", false)
		if spoof == persistentSpoofIP(1) {
			k.expect(t, "G1", "tcp", spoof, "1.1.1.1:443", false)
		}
		k.run("G1", "ip", "address", "del", spoof+"/32", "dev", "eth0")
	}
	ownFlow("spoof-ip-deny", false)
	if k.counter("V1", "ip_spoof_drops") == 0 {
		t.Fatal("IPv4 spoofing did not register ip_spoof_drops")
	}

	// MAC spoofing with the correct IPv4 address (tenant 2's MAC).
	// A MAC change flushes every neighbour of the link, permanent ones
	// included (neigh_changeaddr), so the gateway is pinned again after it, as
	// poolSpoofMACConfiguration and smokeSpoofMACConfiguration do.
	k.run("G1", "ip", "link", "set", "eth0", "address", g2.MAC)
	pinGateway()
	k.expect(t, "G1", "tcp", "", "93.184.216.34:443", false)
	k.run("G1", "ip", "link", "set", "eth0", "address", poolSpoofMAC)
	pinGateway()
	k.expect(t, "G1", "tcp", "", "1.1.1.1:443", false)
	ownFlow("spoof-mac-deny", false)
	k.run("G1", "ip", "link", "set", "eth0", "address", g1.MAC)
	k.run("V1", "ip", "neigh", "flush", "dev", "tap0")
	if k.counter("V1", "mac_spoof_ipv4_drops") == 0 {
		t.Fatal("MAC spoofing did not register mac_spoof_ipv4_drops")
	}
	k.expect(t, "G1", "tcp", "", "93.184.216.34:443", true)

	// IPv6 from the guest: global, link-local to the VM namespace, all-routers.
	before := k.counter("V1", "ipv6_drops")
	k.expect(t, "G1", "tcp", "", "[2001:db8::1]:443", false)
	k.expectLinkLocal(t, "G1", "V1")
	k.expectNoReply(t, "G1", "udp6", "[ff02::2%eth0]:547")
	if k.counter("V1", "ipv6_drops") <= before {
		t.Fatal("guest IPv6 did not register ipv6_drops")
	}
	ownFlow("ipv6-deny", false)

	// Inbound: the host itself cannot open a new connection into a guest, and
	// neither tenant can reach the other in the reverse direction.
	k.serve(k.ns("G1"), g1.GuestIP+":443")
	k.expect(t, "H", "tcp", "", g1.GuestIP+":443", false)
	k.expect(t, "G2", "tcp", "", g1.GuestIP+":443", false)
	k.expect(t, "W", "tcp", "", g1.GuestIP+":443", false)
}

type kernelLab struct {
	t      *testing.T
	ip     string
	nftBin string
	suffix string
}

func newKernelLab(t *testing.T) *kernelLab {
	t.Helper()
	k := &kernelLab{t: t, suffix: fmt.Sprintf("%d", os.Getpid()%100000)}
	var e error
	if k.ip, e = exec.LookPath("ip"); e != nil {
		t.Fatal("ip binary required", e)
	}
	if k.nftBin, e = exec.LookPath("nft"); e != nil {
		t.Fatal("nft binary required", e)
	}
	for _, ns := range []string{"G1", "G2", "V1", "V2", "W"} {
		k.exec("", k.ip, "netns", "add", k.ns(ns))
	}
	t.Cleanup(func() {
		for _, ns := range []string{"G1", "G2", "V1", "V2", "W"} {
			_ = exec.Command(k.ip, "netns", "del", k.ns(ns)).Run()
		}
	})
	k.exec("", k.ip, "link", "set", "lo", "up")
	k.sysctl("", "net.ipv4.ip_forward", "1")
	return k
}

func (k *kernelLab) ns(name string) string {
	if name == "H" || name == "" {
		return ""
	}
	return "acnft" + strings.ToLower(name) + k.suffix
}
func (k *kernelLab) vm(slot int) string { return k.ns(fmt.Sprintf("V%d", slot)) }
func (k *kernelLab) inner(slot int) string {
	return fmt.Sprintf("aci%d", slot)
}
func (k *kernelLab) outer(slot int) string { return fmt.Sprintf("aco%d", slot) }

func (k *kernelLab) exec(ns, binary string, args ...string) string {
	k.t.Helper()
	if ns != "" {
		args = append([]string{"netns", "exec", ns, binary}, args...)
		binary = k.ip
	}
	out, e := exec.Command(binary, args...).CombinedOutput()
	if e != nil {
		k.t.Fatalf("%s %v: %v: %s", binary, args, e, out)
	}
	return string(out)
}
func (k *kernelLab) run(ns string, binary string, args ...string) {
	k.t.Helper()
	if binary == "ip" {
		binary = k.ip
	}
	k.exec(k.ns(ns), binary, args...)
}
func (k *kernelLab) sysctl(ns, key, value string) {
	k.t.Helper()
	path := "/proc/sys/" + strings.ReplaceAll(key, ".", "/")
	k.exec(ns, "/bin/sh", "-c", "echo "+value+" > "+path)
}
func (k *kernelLab) nft(ns, policy string) {
	k.t.Helper()
	args := []string{"-f", "-"}
	binary := k.nftBin
	if ns != "" {
		args = append([]string{"netns", "exec", ns, k.nftBin}, args...)
		binary = k.ip
	}
	cmd := exec.Command(binary, args...)
	cmd.Stdin = strings.NewReader(policy)
	if out, e := cmd.CombinedOutput(); e != nil {
		k.t.Fatalf("nft load in %q: %v: %s\n%s", ns, e, out, policy)
	}
}

// guest builds G<slot> ─ V<slot> ─ H for one pool slot with the production
// addresses, MAC and IPv6 enabled on tap0 exactly as setup does.
func (k *kernelLab) guest(slot int) {
	k.t.Helper()
	a := persistentPoolAddresses(slot)
	g, v := k.ns(fmt.Sprintf("G%d", slot)), k.vm(slot)
	k.exec("", k.ip, "link", "add", "gtap"+fmt.Sprint(slot), "type", "veth", "peer", "name", "geth"+fmt.Sprint(slot))
	k.exec("", k.ip, "link", "set", "gtap"+fmt.Sprint(slot), "netns", v, "name", "tap0")
	k.exec("", k.ip, "link", "set", "geth"+fmt.Sprint(slot), "netns", g, "name", "eth0")
	k.exec("", k.ip, "link", "add", k.outer(slot), "type", "veth", "peer", "name", k.inner(slot))
	k.exec("", k.ip, "link", "set", k.inner(slot), "netns", v)
	k.exec("", k.ip, "address", "add", a.HostIP+"/30", "dev", k.outer(slot))
	k.exec("", k.ip, "link", "set", k.outer(slot), "up")
	k.exec("", k.ip, "route", "add", a.GuestSubnet, "via", a.PeerIP, "dev", k.outer(slot))
	for _, args := range [][]string{
		{"link", "set", "lo", "up"},
		{"address", "add", a.PeerIP + "/30", "dev", k.inner(slot)},
		{"address", "add", a.Gateway + "/30", "dev", "tap0"},
		{"address", "add", "2001:db8::1/64", "dev", "tap0", "nodad"},
		{"link", "set", k.inner(slot), "up"},
		{"link", "set", "tap0", "up"},
		{"route", "add", "default", "via", a.HostIP, "dev", k.inner(slot)},
	} {
		k.exec(v, k.ip, args...)
	}
	k.sysctl(v, "net.ipv4.ip_forward", "1")
	k.sysctl(v, "net.ipv6.conf.tap0.disable_ipv6", "0")
	for _, args := range [][]string{
		{"link", "set", "lo", "up"},
		{"link", "set", "eth0", "address", a.MAC},
		{"address", "add", a.GuestCIDR, "dev", "eth0"},
		{"address", "add", "2001:db8::2/64", "dev", "eth0", "nodad"},
		{"link", "set", "eth0", "up"},
		{"route", "add", "default", "via", a.Gateway, "dev", "eth0"},
	} {
		k.exec(g, k.ip, args...)
	}
	k.sysctl(g, "net.ipv6.conf.eth0.disable_ipv6", "0")
}

func (k *kernelLab) internet() {
	k.t.Helper()
	w := k.ns("W")
	k.exec("", k.ip, "link", "add", "acupl", "type", "veth", "peer", "name", "wan0")
	k.exec("", k.ip, "link", "set", "wan0", "netns", w)
	k.exec("", k.ip, "address", "add", "192.0.2.1/30", "dev", "acupl")
	k.exec("", k.ip, "link", "set", "acupl", "up")
	for _, routed := range []string{"169.254.169.254/32", "100.100.100.200/32", "10.0.0.1/32"} {
		k.exec("", k.ip, "route", "add", routed, "via", "192.0.2.2", "dev", "acupl")
	}
	k.exec("", k.ip, "route", "add", "default", "via", "192.0.2.2", "dev", "acupl")
	for _, args := range [][]string{
		{"link", "set", "lo", "up"},
		{"address", "add", "192.0.2.2/30", "dev", "wan0"},
		{"link", "set", "wan0", "up"},
		{"address", "add", "1.1.1.1/32", "dev", "lo"},
		{"address", "add", "8.8.8.8/32", "dev", "lo"},
		{"address", "add", "93.184.216.34/32", "dev", "lo"},
		{"address", "add", "169.254.169.254/32", "dev", "lo"},
		{"address", "add", "100.100.100.200/32", "dev", "lo"},
		{"address", "add", "10.0.0.1/32", "dev", "lo"},
		{"route", "add", "default", "via", "192.0.2.1", "dev", "wan0"},
	} {
		k.exec(w, k.ip, args...)
	}
}

// inNamespace runs f on a dedicated OS thread switched into ns. The thread is
// never returned to the scheduler (it exits with the goroutine), so the
// namespace switch cannot leak into other goroutines.
func inNamespace(ns string, f func() error) error {
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		if ns != "" {
			fd, e := unix.Open("/run/netns/"+ns, unix.O_RDONLY|unix.O_CLOEXEC, 0)
			if e != nil {
				done <- e
				return
			}
			e = unix.Setns(fd, unix.CLONE_NEWNET)
			unix.Close(fd)
			if e != nil {
				done <- e
				return
			}
		}
		done <- f()
	}()
	return <-done
}

// serve answers every TCP connection with "ok" and echoes every UDP datagram.
// Sockets keep the namespace they were created in.
func (k *kernelLab) serve(ns, addr string) {
	k.t.Helper()
	e := inNamespace(ns, func() error {
		l, e := net.Listen("tcp", addr)
		if e != nil {
			return e
		}
		k.t.Cleanup(func() { l.Close() })
		go func() {
			for {
				c, e := l.Accept()
				if e != nil {
					return
				}
				c.Write([]byte("ok"))
				c.Close()
			}
		}()
		if strings.HasSuffix(addr, ":53") {
			u, e := net.ListenPacket("udp", addr)
			if e != nil {
				return e
			}
			k.t.Cleanup(func() { u.Close() })
			go func() {
				buf := make([]byte, 512)
				for {
					n, from, e := u.ReadFrom(buf)
					if e != nil {
						return
					}
					u.WriteTo(buf[:n], from)
				}
			}()
		}
		return nil
	})
	if e != nil {
		k.t.Fatalf("serve %s in %q: %v", addr, ns, e)
	}
}

// reach reports whether a connection (TCP) or echo (UDP) succeeds within a
// short bound. A refused connection counts as reached: it proves the packet
// crossed the policy, which is what isolation must prevent.
func (k *kernelLab) reach(ns, network, source, addr string) bool {
	var reached bool
	e := inNamespace(k.ns(ns), func() error {
		d := net.Dialer{Timeout: 700 * time.Millisecond}
		if source != "" {
			if network == "tcp" {
				d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(source)}
			} else {
				d.LocalAddr = &net.UDPAddr{IP: net.ParseIP(source)}
			}
		}
		c, e := d.Dial(network, addr)
		if e != nil {
			var errno syscall.Errno
			reached = errors.As(e, &errno) && errno == syscall.ECONNREFUSED
			return nil
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(700 * time.Millisecond))
		if strings.HasPrefix(network, "udp") {
			if _, e = c.Write([]byte("probe")); e != nil {
				return nil
			}
		}
		buf := make([]byte, 8)
		n, e := c.Read(buf)
		var errno syscall.Errno
		reached = n > 0 || (errors.As(e, &errno) && errno == syscall.ECONNREFUSED)
		return nil
	})
	if e != nil {
		k.t.Fatalf("probe from %s: %v", ns, e)
	}
	return reached
}
func (k *kernelLab) expect(t *testing.T, ns, network, source, addr string, want bool) {
	t.Helper()
	if got := k.reach(ns, network, source, addr); got != want {
		t.Fatalf("%s %s %s->%s reached=%v want %v", ns, network, source, addr, got, want)
	}
}
func (k *kernelLab) expectNoReply(t *testing.T, ns, network, addr string) {
	t.Helper()
	if k.reach(ns, network, "", addr) {
		t.Fatalf("%s %s %s answered", ns, network, addr)
	}
}

var linkLocalPattern = regexp.MustCompile(`inet6 (fe80::[0-9a-f:]+)/64`)

func (k *kernelLab) expectLinkLocal(t *testing.T, guest, vm string) {
	t.Helper()
	var m []string
	for deadline := time.Now().Add(5 * time.Second); m == nil; {
		m = linkLocalPattern.FindStringSubmatch(k.exec(k.ns(vm), k.ip, "-6", "address", "show", "dev", "tap0", "scope", "link"))
		if m == nil && time.Now().After(deadline) {
			t.Fatal("tap0 link-local address was never assigned")
		}
		if m == nil {
			time.Sleep(100 * time.Millisecond)
		}
	}
	k.serve(k.ns(vm), "["+m[1]+"%tap0]:443")
	k.expect(t, guest, "tcp", "", "["+m[1]+"%eth0]:443", false)
}

func (k *kernelLab) counter(ns, name string) uint64 {
	k.t.Helper()
	return k.tableCounter(ns, "acpn_test", name)
}
func (k *kernelLab) probeCounter(ns, name string) uint64 {
	k.t.Helper()
	return k.tableCounter(ns, denyProbeTable, name)
}
func (k *kernelLab) tableCounter(ns, table, name string) uint64 {
	k.t.Helper()
	out := k.exec(k.ns(ns), k.nftBin, "-j", "list", "counter", "inet", table, name)
	var doc struct {
		Nftables []struct {
			Counter *struct {
				Packets uint64 `json:"packets"`
			} `json:"counter"`
		} `json:"nftables"`
	}
	if e := json.Unmarshal([]byte(out), &doc); e != nil {
		k.t.Fatal(e)
	}
	for _, o := range doc.Nftables {
		if o.Counter != nil {
			return o.Counter.Packets
		}
	}
	k.t.Fatalf("counter %s missing in %s", name, ns)
	return 0
}
