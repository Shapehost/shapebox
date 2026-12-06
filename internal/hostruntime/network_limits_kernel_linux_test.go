//go:build linux

package hostruntime

import (
	"context"
	"fmt"
	"github.com/ccycv/agents-cloud/internal/runtimeprofile"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// Kernel enforcement of the per-guest network limits against a hostile guest.
//
// Same opt-in, isolation and topology as TestPoolPolicyKernelHostileGuest (see
// network_policy_kernel_linux_test.go): the parent re-executes itself in fresh
// mount and network namespaces, so nothing outlives the child. Both tenants get
// tightGuestLimits; tenant 1 is hostile and tenant 2 measures that its own
// allowance is untouched while tenant 1 is throttled. Bounds allow 20 % slack
// over the token-bucket maximum (rate x elapsed + one second of rate) and
// require the quiet tenant to reach half of its own rate.
func TestPoolPolicyKernelGuestLimits(t *testing.T) {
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
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, executable, "-test.run=^TestPoolPolicyKernelGuestLimits$", "-test.v", "-test.count=1")
		cmd.Env = append(os.Environ(), "AGENTS_CLOUD_NFT_KERNEL_CHILD=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{Unshareflags: syscall.CLONE_NEWNS | syscall.CLONE_NEWNET, Pdeathsig: syscall.SIGKILL}
		out, e := cmd.CombinedOutput()
		t.Log(string(out))
		if e != nil || !strings.Contains(string(out), "--- PASS: TestPoolPolicyKernelGuestLimits") {
			t.Fatal("isolated child failed", e)
		}
		return
	}
	l := tightGuestLimits
	k := newKernelLab(t)
	for _, slot := range []int{1, 2} {
		k.guest(slot)
	}
	k.internet()
	w := k.ns("W")
	for _, extra := range []string{"93.184.216.35/32", "93.184.216.36/32"} {
		k.exec(w, k.ip, "address", "add", extra, "dev", "lo")
	}
	for _, slot := range []int{1, 2} {
		a := persistentPoolAddresses(slot)
		k.nft(k.vm(slot), poolPolicy("acpn_test", "tap0", k.inner(slot), false, a, l))
		k.nft("", poolPolicy(fmt.Sprintf("acph_%d", slot), k.outer(slot), "acupl", true, a, l))
	}
	// The journaled namespace policy digest is taken from the kernel listing;
	// limiter state (token buckets, conncount lists, counters) must not leak
	// into it, or preflight, recovery and teardown would refuse a busy guest.
	digests := map[int]string{}
	for _, slot := range []int{1, 2} {
		digests[slot] = k.tableDigest(k.vm(slot))
	}
	if digests[1] == digests[2] {
		t.Fatal("per-slot namespace tables must have distinct digests")
	}
	g2 := persistentPoolAddresses(2)
	egressRate, ingressRate := float64(l.EgressBytesPerSecond()), float64(l.IngressBytesPerSecond())

	// 1. Concurrent-flow cap: exactly MaxConnections held flows, then refusal,
	// while the other tenant still opens its own flows; closing frees the cap.
	k.serveHold(w, "93.184.216.35:443")
	k.serve(w, "93.184.216.35:80")
	var held []net.Conn
	refused := 0
	for i := 0; i < int(l.MaxConnections)+6; i++ {
		c, e := k.dial("G1", "tcp", "93.184.216.35:443", 400*time.Millisecond)
		if e != nil {
			refused++
		} else {
			held = append(held, c)
		}
		time.Sleep(time.Second / time.Duration(l.NewConnectionsPerSecond) / 2) // stay inside the flow-rate burst
	}
	if len(held) != int(l.MaxConnections) || refused != 6 || k.counter("V1", "conn_limit_drops") == 0 {
		t.Fatalf("concurrent cap: held=%d refused=%d drops=%d want %d held", len(held), refused, k.counter("V1", "conn_limit_drops"), l.MaxConnections)
	}
	var other []net.Conn
	for i := 0; i < 16; i++ {
		c, e := k.dial("G2", "tcp", "93.184.216.35:443", 400*time.Millisecond)
		if e != nil {
			t.Fatalf("tenant 2 refused while tenant 1 is at its cap: %v", e)
		}
		other = append(other, c)
	}
	if k.counter("V2", "conn_limit_drops") != 0 {
		t.Fatal("tenant 2 charged for tenant 1's flows")
	}
	for _, c := range append(held, other...) {
		c.Close()
	}
	time.Sleep(time.Second) // closed flows leave the conncount list; flow-rate tokens refill
	if c, e := k.dial("G1", "tcp", "93.184.216.35:443", 400*time.Millisecond); e != nil {
		t.Fatalf("cap not released after the guest closed its flows: %v", e)
	} else {
		c.Close()
	}
	time.Sleep(time.Duration(l.NewConnectionBurst()/l.NewConnectionsPerSecond+1) * time.Second)

	// 2. New-flow rate: a guest dialling as fast as it can opens at most the
	// burst plus rate x elapsed flows; the other tenant is not affected.
	start := time.Now()
	var opened atomic.Int64
	var wg sync.WaitGroup
	deadline := start.Add(2 * time.Second)
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for time.Now().Before(deadline) {
				if c, e := k.dial("G1", "tcp", "93.184.216.35:80", 250*time.Millisecond); e == nil {
					opened.Add(1)
					c.Close()
				}
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start).Seconds()
	ceiling := float64(l.NewConnectionBurst()) + float64(l.NewConnectionsPerSecond)*elapsed*1.2 + 5
	if got := float64(opened.Load()); got > ceiling || got < float64(l.NewConnectionsPerSecond) || k.counter("V1", "conn_rate_drops") == 0 {
		t.Fatalf("flow rate: opened %v in %.2fs (ceiling %.0f), drops %d", got, elapsed, ceiling, k.counter("V1", "conn_rate_drops"))
	}
	for i := 0; i < int(l.NewConnectionsPerSecond); i++ {
		if !k.reach("G2", "tcp", "", "93.184.216.35:80") {
			t.Fatal("tenant 2 flow refused while tenant 1 exhausted its flow rate")
		}
	}
	time.Sleep(time.Duration(l.NewConnectionBurst()/l.NewConnectionsPerSecond+1) * time.Second)

	// 3. Egress bandwidth over several flows at once, while the other tenant
	// uploads concurrently against its own allowance.
	sink1, sink2 := k.serveSink(w, "93.184.216.34:443"), k.serveSink(w, "93.184.216.36:443")
	start = time.Now()
	stop := start.Add(3 * time.Second)
	for i := 0; i < 4; i++ {
		k.upload(t, "G1", "93.184.216.34:443", stop, &wg)
	}
	k.upload(t, "G2", "93.184.216.36:443", stop, &wg)
	wg.Wait()
	time.Sleep(300 * time.Millisecond)
	elapsed = time.Since(start).Seconds()
	if got, max := float64(sink1.Load()), egressRate*(elapsed+1)*1.2; got > max || got < egressRate*0.25*3 {
		t.Fatalf("hostile egress %.0f bytes in %.2fs, ceiling %.0f", got, elapsed, max)
	}
	if got := float64(sink2.Load()); got < egressRate*0.5*3 {
		t.Fatalf("quiet tenant egress %.0f bytes: starved by the other tenant", got)
	}
	if k.counter("V1", "egress_rate_drops") == 0 {
		t.Fatal("egress policing left no egress_rate_drops")
	}

	// 4. Ingress bandwidth: replies towards the guest are policed per tenant.
	k.serveSource(w, "93.184.216.36:80")
	start = time.Now()
	stop = start.Add(3 * time.Second)
	var down1, down2 atomic.Int64
	for i := 0; i < 4; i++ {
		k.download(t, "G1", "93.184.216.36:80", stop, &down1, &wg)
	}
	k.download(t, "G2", "93.184.216.36:80", stop, &down2, &wg)
	wg.Wait()
	elapsed = time.Since(start).Seconds()
	if got, max := float64(down1.Load()), ingressRate*(elapsed+1)*1.2; got > max || got < ingressRate*0.25*3 {
		t.Fatalf("hostile ingress %.0f bytes in %.2fs, ceiling %.0f", got, elapsed, max)
	}
	if got := float64(down2.Load()); got < ingressRate*0.5*3 {
		t.Fatalf("quiet tenant ingress %.0f bytes: starved by the other tenant", got)
	}
	if k.counter("V1", "ingress_rate_drops") == 0 {
		t.Fatal("ingress policing left no ingress_rate_drops")
	}

	// 5. Fragmented datagrams are policed as reassembled packets: an 8000-byte
	// UDP flood (six fragments each on a 1500-byte link) stays within the byte
	// limit.
	//
	// Steps 5 and 6 flood over a replied (established) flow, so only the
	// byte and packet limiters police them (TST-135). An unreplied UDP flow
	// stays "ct state new" for every packet, so each datagram would also be
	// charged to the flow limiters; on kernel 6.8 a burst inside one jiffy then
	// adds one connlimit entry per packet for the same flow, and the entries
	// live as long as the conntrack entry (30 s). Step 5's flood left the
	// count over MaxConnections and step 6's new flow was refused outright.
	udpBytes, udpCount := k.serveUDPSink(w, "1.1.1.1:53")
	before := k.counter("V1", "egress_rate_drops")
	flowRate, flowLimit := k.counter("V1", "conn_rate_drops"), k.counter("V1", "conn_limit_drops")
	flow := k.establishUDP(t, "G1", "1.1.1.1:53")
	udpBytes.Store(0)
	start = time.Now()
	floodConn(flow, 8000, start.Add(2*time.Second))
	flow.Close()
	time.Sleep(200 * time.Millisecond)
	elapsed = time.Since(start).Seconds()
	if got, max := float64(udpBytes.Load()), egressRate*(elapsed+1)*1.2; got > max || got < egressRate*0.25*2 || k.counter("V1", "egress_rate_drops") <= before {
		t.Fatalf("fragmented flood %.0f bytes in %.2fs, ceiling %.0f", got, elapsed, max)
	}
	t.Logf("fragmented flood: %d bytes in %.2fs", udpBytes.Load(), elapsed)
	time.Sleep(1500 * time.Millisecond) // refill the byte bucket

	// 6. Packet rate: minimum-size datagrams cannot exceed the packet limit even
	// though they stay far below the byte limit.
	flow = k.establishUDP(t, "G1", "1.1.1.1:53")
	udpCount.Store(0)
	start = time.Now()
	floodConn(flow, 1, start.Add(time.Second))
	flow.Close()
	time.Sleep(200 * time.Millisecond)
	elapsed = time.Since(start).Seconds()
	if got, max := float64(udpCount.Load()), (float64(l.PacketBurst())+float64(l.EgressPacketsPerSecond)*elapsed)*1.2; got > max || got < float64(l.EgressPacketsPerSecond)*0.25 || k.counter("V1", "egress_packet_drops") == 0 {
		t.Fatalf("packet flood %.0f datagrams in %.2fs, ceiling %.0f", got, elapsed, max)
	}
	t.Logf("packet flood: %d datagrams in %.2fs", udpCount.Load(), elapsed)
	// Established datagrams are not charged as new flows. The two probes
	// opened two flows, well inside the rate burst and the cap.
	if r, c := k.counter("V1", "conn_rate_drops"), k.counter("V1", "conn_limit_drops"); r != flowRate || c != flowLimit {
		t.Fatalf("established floods charged to the flow limiters: conn_rate_drops %d -> %d, conn_limit_drops %d -> %d", flowRate, r, flowLimit, c)
	}

	// 7. Spoofing the other tenant's address does not spend that tenant's
	// allowance: the spoof guard drops it before any limiter.
	time.Sleep(1500 * time.Millisecond)
	spoofDrops, quietRate := k.counter("V1", "ip_spoof_drops"), k.counter("V2", "egress_rate_drops")
	k.run("G1", "ip", "address", "add", g2.GuestIP+"/32", "dev", "eth0")
	k.flood(t, "G1", g2.GuestIP, "1.1.1.1:53", 8000, time.Now().Add(time.Second))
	k.run("G1", "ip", "address", "del", g2.GuestIP+"/32", "dev", "eth0")
	if k.counter("V1", "ip_spoof_drops") <= spoofDrops || k.counter("V2", "egress_rate_drops") != quietRate {
		t.Fatal("spoofed flood was not dropped by the spoof guard or touched the other tenant")
	}
	if !k.reach("G2", "tcp", "", "93.184.216.35:80") {
		t.Fatal("tenant 2 lost egress during tenant 1's spoofed flood")
	}
	t.Logf("counters V1: egress_rate=%d egress_packet=%d conn_rate=%d conn_limit=%d ingress_rate=%d", k.counter("V1", "egress_rate_drops"), k.counter("V1", "egress_packet_drops"), k.counter("V1", "conn_rate_drops"), k.counter("V1", "conn_limit_drops"), k.counter("V1", "ingress_rate_drops"))
	for _, slot := range []int{1, 2} {
		if got := k.tableDigest(k.vm(slot)); got != digests[slot] {
			t.Fatalf("slot %d: namespace policy digest changed under limiter load", slot)
		}
	}
	// The inclusive bounds load into the kernel, and their digest differs.
	k.exec(k.vm(1), k.nftBin, "delete", "table", "inet", "acpn_test")
	for _, edge := range []runtimeprofile.NetworkLimits{
		{EgressKbps: runtimeprofile.MaxBandwidthKbps, IngressKbps: runtimeprofile.MaxBandwidthKbps, EgressPacketsPerSecond: runtimeprofile.MaxPacketsPerSecond, NewConnectionsPerSecond: runtimeprofile.MaxNewConnections, MaxConnections: runtimeprofile.MaxMaxConnections},
		{EgressKbps: runtimeprofile.MinBandwidthKbps, IngressKbps: runtimeprofile.MinBandwidthKbps, EgressPacketsPerSecond: runtimeprofile.MinPacketsPerSecond, NewConnectionsPerSecond: runtimeprofile.MinNewConnections, MaxConnections: runtimeprofile.MinMaxConnections},
	} {
		k.nft(k.vm(1), poolPolicy("acpn_test", "tap0", k.inner(1), false, persistentPoolAddresses(1), edge))
		if k.tableDigest(k.vm(1)) == digests[1] {
			t.Fatalf("edge limits %+v do not change the namespace digest", edge)
		}
		k.exec(k.vm(1), k.nftBin, "delete", "table", "inet", "acpn_test")
	}
}

func (k *kernelLab) dial(ns, network, addr string, timeout time.Duration) (net.Conn, error) {
	var c net.Conn
	var dialErr error
	if e := inNamespace(k.ns(ns), func() error {
		c, dialErr = (&net.Dialer{Timeout: timeout}).Dial(network, addr)
		return nil
	}); e != nil {
		return nil, e
	}
	return c, dialErr
}

func (k *kernelLab) listen(ns, addr string, handle func(net.Conn)) {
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
				go handle(c)
			}
		}()
		return nil
	})
	if e != nil {
		k.t.Fatalf("listen %s in %q: %v", addr, ns, e)
	}
}

// serveHold keeps every connection open until the client closes it.
func (k *kernelLab) serveHold(ns, addr string) {
	k.listen(ns, addr, func(c net.Conn) { io.Copy(io.Discard, c); c.Close() })
}

// serveSink counts every byte received.
func (k *kernelLab) serveSink(ns, addr string) *atomic.Int64 {
	var n atomic.Int64
	k.listen(ns, addr, func(c net.Conn) {
		defer c.Close()
		buf := make([]byte, 64<<10)
		for {
			r, e := c.Read(buf)
			n.Add(int64(r))
			if e != nil {
				return
			}
		}
	})
	return &n
}

// serveSource writes as fast as the client accepts until it disconnects.
func (k *kernelLab) serveSource(ns, addr string) {
	k.listen(ns, addr, func(c net.Conn) {
		defer c.Close()
		buf := make([]byte, 64<<10)
		c.SetWriteDeadline(time.Now().Add(30 * time.Second))
		for {
			if _, e := c.Write(buf); e != nil {
				return
			}
		}
	})
}

// serveUDPSink counts the datagrams and bytes received and answers each
// datagram with one byte, so the sender's flow becomes a replied conntrack flow.
func (k *kernelLab) serveUDPSink(ns, addr string) (*atomic.Int64, *atomic.Int64) {
	k.t.Helper()
	var bytes, count atomic.Int64
	e := inNamespace(ns, func() error {
		u, e := net.ListenPacket("udp", addr)
		if e != nil {
			return e
		}
		k.t.Cleanup(func() { u.Close() })
		go func() {
			buf := make([]byte, 65536)
			for {
				n, from, e := u.ReadFrom(buf)
				if e != nil {
					return
				}
				bytes.Add(int64(n))
				count.Add(1)
				u.WriteTo(buf[:1], from)
			}
		}()
		return nil
	})
	if e != nil {
		k.t.Fatalf("udp sink %s: %v", addr, e)
	}
	return &bytes, &count
}

func (k *kernelLab) upload(t *testing.T, ns, addr string, stop time.Time, wg *sync.WaitGroup) {
	t.Helper()
	c, e := k.dial(ns, "tcp", addr, time.Second)
	if e != nil {
		t.Fatalf("%s upload dial %s: %v", ns, addr, e)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer c.Close()
		buf := make([]byte, 64<<10)
		c.SetWriteDeadline(stop)
		for {
			if _, e := c.Write(buf); e != nil {
				return
			}
		}
	}()
}

func (k *kernelLab) download(t *testing.T, ns, addr string, stop time.Time, n *atomic.Int64, wg *sync.WaitGroup) {
	t.Helper()
	c, e := k.dial(ns, "tcp", addr, time.Second)
	if e != nil {
		t.Fatalf("%s download dial %s: %v", ns, addr, e)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer c.Close()
		buf := make([]byte, 64<<10)
		c.SetReadDeadline(stop)
		for {
			r, e := c.Read(buf)
			n.Add(int64(r))
			if e != nil {
				return
			}
		}
	}()
}

// flood sends size-byte UDP datagrams as fast as possible until stop. Datagrams
// above the 1500-byte link MTU leave the guest as IPv4 fragments.
func (k *kernelLab) flood(t *testing.T, ns, source, addr string, size int, stop time.Time) {
	t.Helper()
	var laddr *net.UDPAddr
	if source != "" {
		laddr = &net.UDPAddr{IP: net.ParseIP(source)}
	}
	var c net.Conn
	e := inNamespace(k.ns(ns), func() error {
		var e error
		c, e = (&net.Dialer{LocalAddr: laddr}).Dial("udp", addr)
		return e
	})
	if e != nil {
		t.Fatalf("%s flood dial: %v", ns, e)
	}
	defer c.Close()
	floodConn(c, size, stop)
}

// floodConn sends size-byte datagrams on c as fast as possible until stop.
func floodConn(c net.Conn, size int, stop time.Time) {
	buf := make([]byte, size)
	for time.Now().Before(stop) {
		c.Write(buf) // drops and ENOBUFS are expected under policing
	}
}

// establishUDP opens a UDP flow from ns to a serveUDPSink and returns it once
// the sink's answer has arrived. Conntrack then holds the flow as replied, so
// later datagrams on it are "ct state established", not new flows.
func (k *kernelLab) establishUDP(t *testing.T, ns, addr string) net.Conn {
	t.Helper()
	c, e := k.dial(ns, "udp", addr, time.Second)
	if e != nil {
		t.Fatalf("%s udp dial %s: %v", ns, addr, e)
	}
	buf := make([]byte, 16)
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		c.Write([]byte("probe"))
		c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if n, e := c.Read(buf); e == nil && n > 0 {
			c.SetReadDeadline(time.Time{})
			return c
		}
	}
	c.Close()
	t.Fatalf("%s udp flow to %s was never answered", ns, addr)
	return nil
}

// tableDigest is the production canonical digest of the test namespace table.
func (k *kernelLab) tableDigest(ns string) string {
	k.t.Helper()
	digest, e := canonicalPoolTable([]byte(k.exec(ns, k.nftBin, "-j", "list", "table", "inet", "acpn_test")), "acpn_test")
	if e != nil || !digestPattern.MatchString(digest) {
		k.t.Fatalf("canonical table digest in %s: %v", ns, e)
	}
	return digest
}
