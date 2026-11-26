//go:build linux

package hostruntime

import (
	"encoding/binary"
	"encoding/json"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// SEC-06 kernel checks of the VM-namespace ARP guard, called by
// TestPoolPolicyKernelHostileGuest (opt-in, privileged disposable runner).
// G1 writes raw ARP frames on its eth0; V1 must learn only the guest's own
// address and MAC, and every hostile frame is counted by the guard.
func (k *kernelLab) expectARPGuard(t *testing.T, g1, g2 poolAddresses) {
	t.Helper()
	k.run("V1", "ip", "neigh", "flush", "dev", "tap0")
	spoof, malformed := k.arpCounter("V1", "arp_spoof_drops"), k.arpCounter("V1", "arp_malformed_drops")
	k.sendARP(t, "G1", 1, g1.MAC, g1.GuestIP, g1.Gateway)
	if got := k.waitNeighbor("V1", g1.GuestIP, true); got != g1.MAC {
		t.Fatalf("legitimate ARP request not learned: %q", got)
	}
	if k.arpCounter("V1", "arp_spoof_drops") != spoof || k.arpCounter("V1", "arp_malformed_drops") != malformed {
		t.Fatal("legitimate ARP request counted as hostile")
	}
	// Another tenant's address as sender: no neighbour entry, counted.
	k.sendARP(t, "G1", 1, g1.MAC, g2.GuestIP, g1.Gateway)
	if got := k.waitNeighbor("V1", g2.GuestIP, false); got != "" {
		t.Fatalf("spoofed sender address learned: %q", got)
	}
	if k.arpCounter("V1", "arp_spoof_drops") <= spoof {
		t.Fatal("spoofed ARP sender address not counted")
	}
	// The guest's own address with another tenant's MAC: the entry keeps the
	// guest's MAC. Wait past the neighbour locktime so an unguarded kernel
	// would accept the override.
	time.Sleep(1200 * time.Millisecond)
	spoof = k.arpCounter("V1", "arp_spoof_drops")
	k.sendARP(t, "G1", 2, g2.MAC, g1.GuestIP, g1.Gateway)
	time.Sleep(300 * time.Millisecond)
	if got := k.waitNeighbor("V1", g1.GuestIP, true); got != g1.MAC {
		t.Fatalf("guest address re-bound to a forged MAC: %q", got)
	}
	if k.arpCounter("V1", "arp_spoof_drops") <= spoof {
		t.Fatal("spoofed ARP sender MAC not counted")
	}
	// RARP request (operation 3) from otherwise valid fields.
	k.sendARP(t, "G1", 3, g1.MAC, g1.GuestIP, g1.Gateway)
	if k.arpCounter("V1", "arp_malformed_drops") <= malformed {
		t.Fatal("non-request/reply ARP operation not counted")
	}
	// Valid ARP fields in a frame from another MAC: dropped on the Ethernet
	// source alone: V1 learns nothing from it.
	k.run("V1", "ip", "neigh", "flush", "dev", "tap0")
	spoof = k.arpCounter("V1", "arp_spoof_drops")
	k.sendARPFrom(t, "G1", g2.MAC, 1, g1.MAC, g1.GuestIP, g1.Gateway)
	if got := k.waitNeighbor("V1", g1.GuestIP, false); got != "" {
		t.Fatalf("ARP from a forged Ethernet source learned: %q", got)
	}
	if k.arpCounter("V1", "arp_spoof_drops") <= spoof {
		t.Fatal("ARP from a forged Ethernet source not counted")
	}
	// An address-conflict probe (sender 0.0.0.0) for the gateway gets no
	// reply and is counted; the guest's own DAD would only see silence.
	spoof = k.arpCounter("V1", "arp_spoof_drops")
	k.sendARP(t, "G1", 1, g1.MAC, "0.0.0.0", g1.Gateway)
	if k.arpCounter("V1", "arp_spoof_drops") <= spoof {
		t.Fatal("ARP probe from 0.0.0.0 not counted")
	}
	// Gratuitous ARP (request and reply) for the guest's own address and MAC
	// still passes, and so does a plain reply.
	k.run("V1", "ip", "neigh", "flush", "dev", "tap0")
	spoof, malformed = k.arpCounter("V1", "arp_spoof_drops"), k.arpCounter("V1", "arp_malformed_drops")
	for _, op := range []uint16{1, 2} {
		k.sendARP(t, "G1", op, g1.MAC, g1.GuestIP, g1.GuestIP)
	}
	k.sendARP(t, "G1", 2, g1.MAC, g1.GuestIP, g1.Gateway)
	if k.arpCounter("V1", "arp_spoof_drops") != spoof || k.arpCounter("V1", "arp_malformed_drops") != malformed {
		t.Fatal("gratuitous ARP or reply for the guest's own address counted as hostile")
	}
}

func (k *kernelLab) sendARP(t *testing.T, ns string, op uint16, sha, spa, tpa string) {
	t.Helper()
	k.sendARPFrom(t, ns, "", op, sha, spa, tpa)
}

// sendARPFrom writes one broadcast ARP frame on ns's eth0. An empty source is
// the link's own MAC.
func (k *kernelLab) sendARPFrom(t *testing.T, ns, source string, op uint16, sha, spa, tpa string) {
	t.Helper()
	sender, e := net.ParseMAC(sha)
	if e != nil {
		t.Fatal(e)
	}
	from, to := netip.MustParseAddr(spa).As4(), netip.MustParseAddr(tpa).As4()
	e = inNamespace(k.ns(ns), func() error {
		ifi, e := net.InterfaceByName("eth0")
		if e != nil {
			return e
		}
		arp := uint16(unix.ETH_P_ARP)
		proto := arp<<8 | arp>>8 // network order
		fd, e := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(proto))
		if e != nil {
			return e
		}
		defer unix.Close(fd)
		frame := make([]byte, 42)
		copy(frame[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
		copy(frame[6:12], ifi.HardwareAddr)
		if source != "" {
			src, e := net.ParseMAC(source)
			if e != nil {
				return e
			}
			copy(frame[6:12], src)
		}
		binary.BigEndian.PutUint16(frame[12:], unix.ETH_P_ARP)
		binary.BigEndian.PutUint16(frame[14:], 1) // Ethernet
		binary.BigEndian.PutUint16(frame[16:], unix.ETH_P_IP)
		frame[18], frame[19] = 6, 4
		binary.BigEndian.PutUint16(frame[20:], op)
		copy(frame[22:28], sender)
		copy(frame[28:32], from[:])
		copy(frame[38:42], to[:])
		addr := &unix.SockaddrLinklayer{Protocol: proto, Ifindex: ifi.Index, Halen: 6}
		copy(addr.Addr[:], frame[0:6])
		return unix.Sendto(fd, frame, 0, addr)
	})
	if e != nil {
		t.Fatalf("send ARP from %s: %v", ns, e)
	}
}

// waitNeighbor returns the tap0 neighbour MAC for ip in ns, waiting up to
// two seconds for it to appear (present) or confirming it stays absent.
func (k *kernelLab) waitNeighbor(ns, ip string, present bool) string {
	k.t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		var entries []struct {
			Dst    string `json:"dst"`
			Lladdr string `json:"lladdr"`
		}
		if e := json.Unmarshal([]byte(k.exec(k.ns(ns), k.ip, "-j", "neigh", "show", "dev", "tap0")), &entries); e != nil {
			k.t.Fatal(e)
		}
		for _, n := range entries {
			if n.Dst == ip && n.Lladdr != "" {
				return n.Lladdr
			}
		}
		if time.Now().After(deadline) {
			return ""
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (k *kernelLab) linkMAC(ns, dev string) string {
	k.t.Helper()
	var links []struct {
		Address string `json:"address"`
	}
	if e := json.Unmarshal([]byte(k.exec(k.ns(ns), k.ip, "-j", "link", "show", "dev", dev)), &links); e != nil || len(links) != 1 {
		k.t.Fatalf("link %s in %s: %v", dev, ns, e)
	}
	return links[0].Address
}

func (k *kernelLab) arpCounter(ns, name string) uint64 {
	k.t.Helper()
	out := k.exec(k.ns(ns), k.nftBin, "-j", "list", "counter", "arp", "acpn_test", name)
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
	k.t.Fatalf("ARP counter %s missing in %s", name, ns)
	return 0
}
