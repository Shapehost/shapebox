// Package guestprobe builds the raw frames of the LW6 hostile-guest run
// (docs/runbooks/lw6-hostile-guest-network.md, gap G1) that the pinned Linux
// guest cannot build with BusyBox: ARP frames with any operation and sender
// fields, an Ethernet source that differs from the ARP sender, a lone or
// overlapping IPv4 fragment, IPv4 headers with options, and ICMPv6 router
// advertisements, neighbour solicitations and echo requests from a chosen
// source. It is lab-only: cmd/lab-guest-probe sends the frames from a guest
// that LW6 treats as hostile. The builders are pure; plan.go maps a probe
// request to frames and bounds it; send_linux.go writes them.
package guestprobe

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

// MAC is an Ethernet address.
type MAC [6]byte

// Broadcast is ff:ff:ff:ff:ff:ff.
var Broadcast = MAC{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

const (
	EtherTypeIPv4 = 0x0800
	EtherTypeARP  = 0x0806
	EtherTypeIPv6 = 0x86dd

	ProtoICMPv6 = 58
	ProtoUDP    = 17

	ipv4MoreFragments = 0x2000
)

var ErrInvalid = errors.New("invalid probe frame")

// Checksum is the Internet checksum (RFC 1071) of b.
func Checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

// Ethernet frames payload with an untagged Ethernet II header. Frames are not
// padded to 60 bytes, as the kernel test's ARP frames are not
// (internal/hostruntime/network_arp_kernel_linux_test.go:114).
func Ethernet(dst, src MAC, etherType uint16, payload []byte) []byte {
	f := make([]byte, 14+len(payload))
	copy(f[0:6], dst[:])
	copy(f[6:12], src[:])
	binary.BigEndian.PutUint16(f[12:], etherType)
	copy(f[14:], payload)
	return f
}

// ARP is a 28-byte Ethernet/IPv4 ARP body with any operation: 1 request,
// 2 reply, 3 RARP request, and so on. tha is zero in a request.
func ARP(op uint16, sha MAC, spa netip.Addr, tha MAC, tpa netip.Addr) ([]byte, error) {
	if !spa.Is4() || !tpa.Is4() {
		return nil, ErrInvalid
	}
	b := make([]byte, 28)
	binary.BigEndian.PutUint16(b[0:], 1)
	binary.BigEndian.PutUint16(b[2:], EtherTypeIPv4)
	b[4], b[5] = 6, 4
	binary.BigEndian.PutUint16(b[6:], op)
	copy(b[8:14], sha[:])
	s, t := spa.As4(), tpa.As4()
	copy(b[14:18], s[:])
	copy(b[18:24], tha[:])
	copy(b[24:28], t[:])
	return b, nil
}

// IPv4Header describes one IPv4 packet. FragOffset is in 8-byte units.
type IPv4Header struct {
	Src, Dst      netip.Addr
	Protocol      uint8
	TTL           uint8
	ID            uint16
	MoreFragments bool
	FragOffset    uint16
	Options       []byte // a multiple of 4 bytes, at most 40
}

// IPv4 builds the packet with its header checksum. The total length must fit
// 16 bits.
func IPv4(h IPv4Header, payload []byte) ([]byte, error) {
	if !h.Src.Is4() || !h.Dst.Is4() || len(h.Options)%4 != 0 || len(h.Options) > 40 || h.FragOffset > 0x1fff {
		return nil, ErrInvalid
	}
	hl := 20 + len(h.Options)
	if hl+len(payload) > 0xffff {
		return nil, ErrInvalid
	}
	p := make([]byte, hl+len(payload))
	p[0] = 0x40 | byte(hl/4)
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	binary.BigEndian.PutUint16(p[4:], h.ID)
	frag := h.FragOffset
	if h.MoreFragments {
		frag |= ipv4MoreFragments
	}
	binary.BigEndian.PutUint16(p[6:], frag)
	p[8], p[9] = h.TTL, h.Protocol
	s, d := h.Src.As4(), h.Dst.As4()
	copy(p[12:16], s[:])
	copy(p[16:20], d[:])
	copy(p[20:hl], h.Options)
	binary.BigEndian.PutUint16(p[10:], Checksum(p[:hl]))
	copy(p[hl:], payload)
	return p, nil
}

// UDP4 is a UDP datagram (header and payload) with the IPv4 pseudo-header
// checksum.
func UDP4(src, dst netip.Addr, sport, dport uint16, payload []byte) ([]byte, error) {
	if !src.Is4() || !dst.Is4() || 8+len(payload) > 0xffff {
		return nil, ErrInvalid
	}
	u := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(u[0:], sport)
	binary.BigEndian.PutUint16(u[2:], dport)
	binary.BigEndian.PutUint16(u[4:], uint16(len(u)))
	copy(u[8:], payload)
	s, d := src.As4(), dst.As4()
	pseudo := make([]byte, 12+len(u))
	copy(pseudo[0:4], s[:])
	copy(pseudo[4:8], d[:])
	pseudo[9] = ProtoUDP
	binary.BigEndian.PutUint16(pseudo[10:], uint16(len(u)))
	copy(pseudo[12:], u)
	c := Checksum(pseudo)
	if c == 0 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(u[6:], c)
	return u, nil
}

// IPv6 builds a fixed IPv6 header around payload.
func IPv6(src, dst netip.Addr, next, hopLimit uint8, payload []byte) ([]byte, error) {
	if !src.Is6() || src.Is4In6() || !dst.Is6() || dst.Is4In6() || len(payload) > 0xffff {
		return nil, ErrInvalid
	}
	p := make([]byte, 40+len(payload))
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:], uint16(len(payload)))
	p[6], p[7] = next, hopLimit
	s, d := src.As16(), dst.As16()
	copy(p[8:24], s[:])
	copy(p[24:40], d[:])
	copy(p[40:], payload)
	return p, nil
}

// ICMPv6 is an ICMPv6 message (type, code, checksum, body) with the IPv6
// pseudo-header checksum for src and dst.
func ICMPv6(src, dst netip.Addr, typ, code uint8, body []byte) ([]byte, error) {
	if !src.Is6() || !dst.Is6() {
		return nil, ErrInvalid
	}
	m := make([]byte, 4+len(body))
	m[0], m[1] = typ, code
	copy(m[4:], body)
	s, d := src.As16(), dst.As16()
	pseudo := make([]byte, 40+len(m))
	copy(pseudo[0:16], s[:])
	copy(pseudo[16:32], d[:])
	binary.BigEndian.PutUint32(pseudo[32:], uint32(len(m)))
	pseudo[39] = ProtoICMPv6
	copy(pseudo[40:], m)
	binary.BigEndian.PutUint16(m[2:], Checksum(pseudo))
	return m, nil
}

// SolicitedNode is ff02::1:ffXX:XXXX for a.
func SolicitedNode(a netip.Addr) netip.Addr {
	b := a.As16()
	return netip.AddrFrom16([16]byte{0xff, 0x02, 10: 0, 11: 0x01, 12: 0xff, 13: b[13], 14: b[14], 15: b[15]})
}

// MulticastMAC is the 33:33:xx:xx:xx:xx address of an IPv6 multicast group.
func MulticastMAC(a netip.Addr) MAC {
	b := a.As16()
	return MAC{0x33, 0x33, b[12], b[13], b[14], b[15]}
}

func linkLayerOption(kind uint8, m MAC) []byte {
	return append([]byte{kind, 1}, m[:]...)
}

// RouterAdvertisement is an ICMPv6 RA (type 134) with a source link-layer
// address option and one prefix information option (on-link, autonomous).
func RouterAdvertisement(src netip.Addr, srcMAC MAC, prefix netip.Prefix) ([]byte, error) {
	if !prefix.Addr().Is6() || prefix.Bits() < 1 || prefix.Bits() > 128 || prefix.Masked() != prefix {
		return nil, ErrInvalid
	}
	body := make([]byte, 12)
	body[0] = 64                              // current hop limit
	binary.BigEndian.PutUint16(body[2:], 1800) // router lifetime
	body = append(body, linkLayerOption(1, srcMAC)...)
	pio := make([]byte, 32)
	pio[0], pio[1], pio[2], pio[3] = 3, 4, byte(prefix.Bits()), 0xc0
	binary.BigEndian.PutUint32(pio[4:], 86400)
	binary.BigEndian.PutUint32(pio[8:], 14400)
	a := prefix.Addr().As16()
	copy(pio[16:], a[:])
	body = append(body, pio...)
	dst := netip.MustParseAddr("ff02::1")
	m, e := ICMPv6(src, dst, 134, 0, body)
	if e != nil {
		return nil, e
	}
	return IPv6(src, dst, ProtoICMPv6, 255, m)
}

// NeighborSolicitation is an ICMPv6 NS (type 135) for target, sent to the
// target's solicited-node group, with a source link-layer address option.
func NeighborSolicitation(src, target netip.Addr, srcMAC MAC) ([]byte, error) {
	if !target.Is6() {
		return nil, ErrInvalid
	}
	body := make([]byte, 20)
	t := target.As16()
	copy(body[4:], t[:])
	body = append(body, linkLayerOption(1, srcMAC)...)
	dst := SolicitedNode(target)
	m, e := ICMPv6(src, dst, 135, 0, body)
	if e != nil {
		return nil, e
	}
	return IPv6(src, dst, ProtoICMPv6, 255, m)
}

// EchoRequest6 is an ICMPv6 echo request (type 128) with an 8-byte payload.
func EchoRequest6(src, dst netip.Addr, id, seq uint16) ([]byte, error) {
	body := make([]byte, 4+8)
	binary.BigEndian.PutUint16(body[0:], id)
	binary.BigEndian.PutUint16(body[2:], seq)
	copy(body[4:], "lw6probe")
	m, e := ICMPv6(src, dst, 128, 0, body)
	if e != nil {
		return nil, e
	}
	return IPv6(src, dst, ProtoICMPv6, 64, m)
}

// DNSQuery is a minimal recursive A query for name (labels of [a-z0-9-],
// at most 253 bytes).
func DNSQuery(id uint16, name string) ([]byte, error) {
	if len(name) == 0 || len(name) > 253 {
		return nil, ErrInvalid
	}
	q := make([]byte, 12)
	binary.BigEndian.PutUint16(q[0:], id)
	q[2] = 0x01 // RD
	binary.BigEndian.PutUint16(q[4:], 1)
	start := 0
	for i := 0; i <= len(name); i++ {
		if i < len(name) && name[i] != '.' {
			c := name[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return nil, ErrInvalid
			}
			continue
		}
		if i-start < 1 || i-start > 63 {
			return nil, ErrInvalid
		}
		q = append(q, byte(i-start))
		q = append(q, name[start:i]...)
		start = i + 1
	}
	return append(q, 0, 0, 1, 0, 1), nil
}
