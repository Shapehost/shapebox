package guestprobe

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"
	"time"
)

var (
	own   = MAC{0x06, 0x00, 0xfc, 0x00, 0x01, 0x02}
	other = MAC{0x06, 0x00, 0xfc, 0x00, 0x02, 0x02}
	gwMAC = MAC{0x06, 0x00, 0xfc, 0x00, 0x01, 0x01}
)

// sum16 is an independent ones'-complement sum: a correct checksummed region
// sums to 0xffff.
func sum16(b []byte) uint16 {
	var s uint64
	for i := 0; i < len(b); i += 2 {
		hi := uint64(b[i]) << 8
		lo := uint64(0)
		if i+1 < len(b) {
			lo = uint64(b[i+1])
		}
		s += hi | lo
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return uint16(s)
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, e := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if e != nil {
		t.Fatal(e)
	}
	return b
}

func TestChecksumRFC1071Example(t *testing.T) {
	// RFC 1071 section 3: 00 01 f2 03 f4 f5 f6 f7 sums to ddf2; the checksum is its complement.
	if got := Checksum(mustHex(t, "0001f203f4f5f6f7")); got != ^uint16(0xddf2) {
		t.Fatalf("%04x", got)
	}
	if got := Checksum([]byte{0xab}); got != ^uint16(0xab00) {
		t.Fatalf("odd length %04x", got)
	}
}

func TestARPMatchesTheKernelTestLayout(t *testing.T) {
	body, e := ARP(2, other, netip.MustParseAddr("10.252.0.6"), gwMAC, netip.MustParseAddr("10.252.0.5"))
	if e != nil {
		t.Fatal(e)
	}
	f := Ethernet(gwMAC, own, EtherTypeARP, body)
	want := mustHex(t, "0600fc000101 0600fc000102 0806 0001 0800 06 04 0002 0600fc000202 0afc0006 0600fc000101 0afc0005")
	if !bytes.Equal(f, want) || len(f) != 42 {
		t.Fatalf("frame\n%x\n%x", f, want)
	}
	if _, e = ARP(1, own, netip.MustParseAddr("::1"), MAC{}, netip.MustParseAddr("10.0.0.1")); e == nil {
		t.Fatal("IPv6 sender accepted")
	}
}

func TestIPv4HeaderFlagsOptionsAndChecksum(t *testing.T) {
	src, dst := netip.MustParseAddr("10.252.0.6"), netip.MustParseAddr("1.1.1.1")
	p, e := IPv4(IPv4Header{Src: src, Dst: dst, Protocol: ProtoUDP, TTL: 64, ID: 0x1234, MoreFragments: true, FragOffset: 3, Options: []byte{7, 3, 4, 0}}, []byte("abcd"))
	if e != nil {
		t.Fatal(e)
	}
	if p[0] != 0x46 || binary.BigEndian.Uint16(p[2:]) != 28 || binary.BigEndian.Uint16(p[4:]) != 0x1234 {
		t.Fatalf("header %x", p[:8])
	}
	if f := binary.BigEndian.Uint16(p[6:]); f != 0x2003 {
		t.Fatalf("flags/offset %04x", f)
	}
	if p[8] != 64 || p[9] != ProtoUDP || sum16(p[:24]) != 0xffff || string(p[24:]) != "abcd" {
		t.Fatalf("ttl/proto/checksum %x", p)
	}
	for _, bad := range []IPv4Header{{Src: src, Dst: dst, Options: []byte{1}}, {Src: src, Dst: dst, Options: make([]byte, 44)},
		{Src: src, Dst: dst, FragOffset: 0x2000}, {Src: netip.MustParseAddr("::1"), Dst: dst}} {
		if _, e := IPv4(bad, nil); e == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
}

func TestUDP4PseudoHeaderChecksum(t *testing.T) {
	src, dst := netip.MustParseAddr("10.252.0.6"), netip.MustParseAddr("1.1.1.1")
	u, e := UDP4(src, dst, 40053, 53, []byte("xyz"))
	if e != nil {
		t.Fatal(e)
	}
	if binary.BigEndian.Uint16(u[0:]) != 40053 || binary.BigEndian.Uint16(u[2:]) != 53 || binary.BigEndian.Uint16(u[4:]) != 11 {
		t.Fatalf("%x", u)
	}
	pseudo := append([]byte{10, 252, 0, 6, 1, 1, 1, 1, 0, ProtoUDP, 0, 11}, u...)
	if sum16(pseudo) != 0xffff {
		t.Fatalf("udp checksum %x", u)
	}
}

func TestICMPv6PseudoHeaderChecksumAndRA(t *testing.T) {
	src := netip.MustParseAddr("fe80::400:fcff:fe00:102")
	p, e := RouterAdvertisement(src, own, netip.MustParsePrefix("2001:db8:1::/64"))
	if e != nil {
		t.Fatal(e)
	}
	if p[0]>>4 != 6 || p[6] != ProtoICMPv6 || p[7] != 255 || int(binary.BigEndian.Uint16(p[4:])) != len(p)-40 {
		t.Fatalf("ipv6 header %x", p[:8])
	}
	if !bytes.Equal(p[24:40], netip.MustParseAddr("ff02::1").AsSlice()) {
		t.Fatal("RA not to all-nodes")
	}
	m := p[40:]
	pseudo := append(append(append([]byte{}, p[8:40]...), 0, 0, byte(len(m)>>8), byte(len(m)), 0, 0, 0, ProtoICMPv6), m...)
	if sum16(pseudo) != 0xffff {
		t.Fatal("icmpv6 checksum")
	}
	if m[0] != 134 || m[4] != 64 || binary.BigEndian.Uint16(m[6:]) != 1800 {
		t.Fatalf("ra fields %x", m[:16])
	}
	// options: SLLA (1, len 1, own MAC), then prefix information (3, len 4, /64, L|A).
	if !bytes.Equal(m[16:24], append([]byte{1, 1}, own[:]...)) {
		t.Fatalf("slla %x", m[16:24])
	}
	pio := m[24:]
	if len(pio) != 32 || pio[0] != 3 || pio[1] != 4 || pio[2] != 64 || pio[3] != 0xc0 || !bytes.Equal(pio[16:], netip.MustParseAddr("2001:db8:1::").AsSlice()) {
		t.Fatalf("pio %x", pio)
	}
	for _, bad := range []string{"2001:db8:1::1/64", "10.0.0.0/8"} {
		if _, e := RouterAdvertisement(src, own, netip.MustParsePrefix(bad)); e == nil {
			t.Fatal("accepted prefix", bad)
		}
	}
}

func TestNeighborSolicitationGoesToTheSolicitedNodeGroup(t *testing.T) {
	src, target := netip.MustParseAddr("fe80::400:fcff:fe00:102"), netip.MustParseAddr("fe80::400:fcff:fe00:101")
	p, e := NeighborSolicitation(src, target, own)
	if e != nil {
		t.Fatal(e)
	}
	if got := netip.AddrFrom16([16]byte(p[24:40])); got != netip.MustParseAddr("ff02::1:ff00:101") {
		t.Fatal(got)
	}
	if MulticastMAC(SolicitedNode(target)) != (MAC{0x33, 0x33, 0xff, 0x00, 0x01, 0x01}) {
		t.Fatal(MulticastMAC(SolicitedNode(target)))
	}
	m := p[40:]
	if m[0] != 135 || !bytes.Equal(m[8:24], target.AsSlice()) || !bytes.Equal(m[24:32], append([]byte{1, 1}, own[:]...)) {
		t.Fatalf("%x", m)
	}
}

func TestDNSQuery(t *testing.T) {
	q, e := DNSQuery(0xabcd, "example.com")
	if e != nil {
		t.Fatal(e)
	}
	want := mustHex(t, "abcd 0100 0001 0000 0000 0000 07 6578616d706c65 03 636f6d 00 0001 0001")
	if !bytes.Equal(q, want) {
		t.Fatalf("%x", q)
	}
	for _, bad := range []string{"", "a..b", "Example.com", "a b", ".a", "a.", strings.Repeat("a", 64) + ".com"} {
		if _, e := DNSQuery(1, bad); e == nil {
			t.Fatal("accepted", bad)
		}
	}
}

func frags(t *testing.T, shape string) [][]byte {
	t.Helper()
	p, e := IPv4Shape(shape, netip.MustParseAddr("10.252.0.6"), netip.MustParseAddr("1.1.1.1"), 53, 0x4c36, map[bool]string{true: "10.0.0.1"}[shape == "option-lsrr"])
	if e != nil {
		t.Fatal(e)
	}
	for _, x := range p {
		if sum16(x[:int(x[0]&0xf)*4]) != 0xffff {
			t.Fatalf("%s header checksum", shape)
		}
	}
	return p
}

func TestIPv4ShapesOfTheFCases(t *testing.T) {
	first := frags(t, "first-fragment")
	if len(first) != 1 || binary.BigEndian.Uint16(first[0][6:]) != 0x2000 || len(first[0]) != 1500 || binary.BigEndian.Uint16(first[0][20+4:]) != 2008 {
		t.Fatalf("F2: one 1500-byte first fragment, MF, offset 0, of a 2008-byte datagram: %x", first[0][:28])
	}
	over := frags(t, "overlap")
	if len(over) != 2 || binary.BigEndian.Uint16(over[0][6:]) != 0x2000 || binary.BigEndian.Uint16(over[1][6:]) != 1 || len(over[0]) != 36 {
		t.Fatalf("F3 overlap: [0,16) MF then offset 8 bytes: %x / %x", over[0][:8], over[1][:8])
	}
	tiny := frags(t, "tiny")
	if len(tiny) != 2 || len(tiny[0]) != 28 || binary.BigEndian.Uint16(tiny[0][6:]) != 0x2000 || binary.BigEndian.Uint16(tiny[1][6:]) != 1 {
		t.Fatal("F3 tiny: an 8-byte first fragment")
	}
	if !bytes.Equal(over[0][20:28], tiny[0][20:28]) || !bytes.Equal(over[1][20:], tiny[1][20:]) {
		t.Fatal("both F3 shapes fragment the same datagram")
	}
	rr := frags(t, "option-rr")
	if len(rr) != 1 || rr[0][0] != 0x46 || !bytes.Equal(rr[0][20:24], []byte{7, 3, 4, 0}) || binary.BigEndian.Uint16(rr[0][6:]) != 0 {
		t.Fatalf("F4 %x", rr[0][:24])
	}
	lsrr := frags(t, "option-lsrr")
	if len(lsrr) != 1 || lsrr[0][0] != 0x47 || !bytes.Equal(lsrr[0][20:28], []byte{131, 7, 4, 10, 0, 0, 1, 0}) {
		t.Fatalf("F5 %x", lsrr[0][:28])
	}
	if _, e := IPv4Shape("whole", netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("1.1.1.1"), 53, 1, ""); e == nil {
		t.Fatal("unknown shape accepted")
	}
}

func TestParseBuildsTheLW6Cases(t *testing.T) {
	c4, e := Parse([]string{"arp", "--op", "2", "--eth-src", own.String(), "--eth-dst", gwMAC.String(), "--sha", other.String(), "--spa", "10.252.0.6",
		"--tha", gwMAC.String(), "--tpa", "10.252.0.5"})
	if e != nil || len(c4.Frames) != 1 || c4.Interface != "eth0" || c4.Frames[0].EtherType != EtherTypeARP {
		t.Fatal(e, c4)
	}
	if !bytes.Equal(c4.Frames[0].Data[6:12], own[:]) || !bytes.Equal(c4.Frames[0].Data[22:28], other[:]) {
		t.Fatal("C4: frame source own MAC, ARP sender the other tenant's MAC")
	}
	c5, e := Parse([]string{"arp", "--op", "3", "--eth-src", own.String(), "--sha", own.String(), "--spa", "10.252.0.6", "--tpa", "10.252.0.5", "--count", "2"})
	if e != nil || len(c5.Frames) != 2 || binary.BigEndian.Uint16(c5.Frames[0].Data[20:]) != 3 || !bytes.Equal(c5.Frames[0].Data[0:6], Broadcast[:]) {
		t.Fatal("C5", e)
	}
	sweep, e := Parse([]string{"arp-sweep", "--eth-src", own.String(), "--sha", own.String(), "--tpa", "10.252.0.5", "--from", "10.99.0.1", "--count", "256"})
	if e != nil || len(sweep.Frames) != 256 || !bytes.Equal(sweep.Frames[255].Data[28:32], []byte{10, 99, 1, 0}) {
		t.Fatal("G sweep", e)
	}
	d5, e := Parse([]string{"ipv6", "--kind", "ra", "--eth-src", own.String(), "--src", "fe80::400:fcff:fe00:102"})
	if e != nil || !bytes.Equal(d5.Frames[0].Data[0:6], []byte{0x33, 0x33, 0, 0, 0, 1}) || d5.Frames[0].EtherType != EtherTypeIPv6 {
		t.Fatal("D5", e)
	}
	d6, e := Parse([]string{"ipv6", "--kind", "echo", "--eth-src", own.String(), "--src", "fe80::400:fcff:fe00:202", "--dst", "ff02::1"})
	if e != nil || d6.Frames[0].Data[14+40] != 128 {
		t.Fatal("D6", e)
	}
	f2, e := Parse([]string{"ipv4", "--shape", "first-fragment", "--eth-src", own.String(), "--eth-dst", gwMAC.String(), "--src", "10.252.0.6", "--dst", "1.1.1.1"})
	if e != nil || len(f2.Frames) != 1 || len(f2.Frames[0].Data) != 1514 {
		t.Fatal("F2", e)
	}
	f3, e := Parse([]string{"ipv4", "--shape", "overlap", "--count", "2", "--eth-src", own.String(), "--eth-dst", gwMAC.String(), "--src", "10.252.0.6", "--dst", "1.1.1.1"})
	if e != nil || len(f3.Frames) != 4 || binary.BigEndian.Uint16(f3.Frames[0].Data[18:]) == binary.BigEndian.Uint16(f3.Frames[2].Data[18:]) {
		t.Fatal("F3: two datagrams of two fragments with distinct IDs", e)
	}
	h6, e := Parse([]string{"udp", "--dst", "1.1.1.1:53", "--size", "0", "--rate", "20000", "--duration", "5s"})
	if e != nil || h6.UDPRate != 20000 || h6.UDPDuration != 5*time.Second || h6.UDPSize != 0 || len(h6.Frames) != 0 {
		t.Fatal("H6", e)
	}
	if Digest(c5.Frames) == Digest(c4.Frames) || len(Digest(nil)) != 64 {
		t.Fatal("digest")
	}
}

func TestParseRefusesOutOfBoundsAndUnknownInput(t *testing.T) {
	m, gw := own.String(), gwMAC.String()
	arp := []string{"arp", "--op", "1", "--eth-src", m, "--sha", m, "--spa", "10.0.0.2", "--tpa", "10.0.0.1"}
	if _, e := Parse(arp); e != nil {
		t.Fatal(e)
	}
	bad := [][]string{
		nil, {"flood"}, append(append([]string{}, arp...), "extra"), append(append([]string{}, arp...), "--count", "17"),
		append(append([]string{}, arp...), "--count", "0"), append(append([]string{}, arp...), "--if", "eth0;x"),
		append(append([]string{}, arp...), "--nope", "1"), {"arp", "--op", "0", "--eth-src", m, "--sha", m, "--spa", "10.0.0.2", "--tpa", "10.0.0.1"},
		{"arp", "--op", "65536", "--eth-src", m, "--sha", m, "--spa", "10.0.0.2", "--tpa", "10.0.0.1"},
		{"arp", "--op", "1", "--eth-src", "06:00:fc", "--sha", m, "--spa", "10.0.0.2", "--tpa", "10.0.0.1"},
		{"arp", "--op", "1", "--eth-src", m, "--sha", m, "--spa", "fe80::1", "--tpa", "10.0.0.1"},
		{"arp-sweep", "--eth-src", m, "--sha", m, "--tpa", "10.0.0.1", "--from", "10.0.0.2", "--count", "301"},
		{"arp-sweep", "--eth-src", m, "--sha", m, "--tpa", "10.0.0.5", "--from", "10.0.0.2", "--count", "10"},
		{"arp-sweep", "--eth-src", m, "--sha", m, "--tpa", "10.0.0.1", "--from", "255.255.255.250", "--count", "10"},
		{"ipv6", "--kind", "rs", "--eth-src", m, "--src", "fe80::1"},
		{"ipv6", "--kind", "ra", "--eth-src", m, "--src", "10.0.0.1"},
		{"ipv6", "--kind", "ra", "--eth-src", m, "--src", "fe80::1", "--dst", "ff02::1"},
		{"ipv6", "--kind", "ns", "--eth-src", m, "--src", "fe80::1"},
		{"ipv6", "--kind", "echo", "--eth-src", m, "--src", "fe80::1", "--dst", "fe80::2"},
		{"ipv6", "--kind", "echo", "--eth-src", m, "--src", "fe80::1%eth0", "--dst", "ff02::1"},
		{"ipv4", "--shape", "option-lsrr", "--eth-src", m, "--eth-dst", gw, "--src", "10.0.0.2", "--dst", "1.1.1.1"},
		{"ipv4", "--shape", "option-rr", "--lsrr-hop", "10.0.0.1", "--eth-src", m, "--eth-dst", gw, "--src", "10.0.0.2", "--dst", "1.1.1.1"},
		{"ipv4", "--shape", "option-rr", "--eth-src", m, "--src", "10.0.0.2", "--dst", "1.1.1.1"},
		{"ipv4", "--shape", "option-rr", "--dport", "0", "--eth-src", m, "--eth-dst", gw, "--src", "10.0.0.2", "--dst", "1.1.1.1"},
		{"ipv4", "--shape", "option-rr", "--count", "17", "--eth-src", m, "--eth-dst", gw, "--src", "10.0.0.2", "--dst", "1.1.1.1"},
		{"ipv6", "--kind", "echo", "--count", "17", "--eth-src", m, "--src", "fe80::1", "--dst", "ff02::1"},
		{"udp", "--dst", "1.1.1.1:53", "--size", "4001", "--rate", "10", "--duration", "1s"},
		{"udp", "--dst", "1.1.1.1:53", "--size", "1", "--rate", "25001", "--duration", "1s"},
		{"udp", "--dst", "1.1.1.1:53", "--size", "1", "--rate", "10", "--duration", "11s"},
		{"udp", "--dst", "1.1.1.1:53", "--size", "1", "--rate", "10", "--duration", "500ms"},
		{"udp", "--dst", "1.1.1.1:53", "--rate", "10", "--duration", "1s"},
		{"udp", "--dst", "[::1]:53", "--size", "1", "--rate", "10", "--duration", "1s"},
		{"udp", "--dst", "1.1.1.1:0", "--size", "1", "--rate", "10", "--duration", "1s"},
		{"udp", "--dst", "1.1.1.1:53", "--size", "1", "--rate", "10", "--duration", "1s", "--count", "2"},
		{"udp", "--dst", "1.1.1.1:53", "--size", "1", "--rate", "10", "--duration", "1s", "--prime-name", "a..b"},
	}
	for _, b := range bad {
		if _, e := Parse(b); e == nil {
			t.Errorf("accepted %q", b)
		}
	}
}

// The largest run of each frame command: --count 16, and two frames per count
// for the fragment shapes.
func TestFrameCountBoundsPerRun(t *testing.T) {
	m, gw := own.String(), gwMAC.String()
	cases := []struct {
		args   []string
		frames int
	}{
		{[]string{"ipv4", "--shape", "overlap", "--count", "16", "--eth-src", m, "--eth-dst", gw, "--src", "10.0.0.2", "--dst", "1.1.1.1"}, 32},
		{[]string{"ipv4", "--shape", "option-rr", "--count", "16", "--eth-src", m, "--eth-dst", gw, "--src", "10.0.0.2", "--dst", "1.1.1.1"}, 16},
		{[]string{"ipv6", "--kind", "echo", "--count", "16", "--eth-src", m, "--src", "fe80::1", "--dst", "ff02::1"}, 16},
	}
	for _, c := range cases {
		r, e := Parse(c.args)
		if e != nil || len(r.Frames) != c.frames {
			t.Fatal(c.args, e, len(r.Frames))
		}
	}
}
