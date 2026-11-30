package guestprobe

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"time"
)

// Bounds of one probe run. A hostile tenant needs no permission to send these
// frames; the bounds keep one LW6 case to what the runbook asks for.
const (
	MaxFrames      = 16  // arp, ipv6, ipv4
	MaxSweep       = 300 // arp-sweep (LW6 G uses 256)
	MaxUDPSize     = 4000
	MaxUDPRate     = 25000 // datagrams per second (H6: 20 000/s limit plus burst)
	MaxUDPDuration = 10 * time.Second
	sourcePort     = 40053
)

// Frame is one raw Ethernet frame and the protocol it is sent as.
type Frame struct {
	Data      []byte
	EtherType uint16
}

// Request is one parsed probe invocation.
type Request struct {
	Command   string
	Interface string
	Frames    []Frame
	// udp only
	UDPTarget   netip.AddrPort
	UDPSize     int
	UDPRate     int
	UDPDuration time.Duration
	PrimeName   string
	Summary     map[string]string
}

var ifName = regexp.MustCompile(`^[a-z][a-z0-9]{0,14}$`)

func parseMAC(s string) (MAC, error) {
	hw, e := net.ParseMAC(s)
	if e != nil || len(hw) != 6 {
		return MAC{}, fmt.Errorf("%q is not an Ethernet address", s)
	}
	var m MAC
	copy(m[:], hw)
	return m, nil
}

func parse4(s string) (netip.Addr, error) {
	a, e := netip.ParseAddr(s)
	if e != nil || !a.Is4() {
		return netip.Addr{}, fmt.Errorf("%q is not an IPv4 address", s)
	}
	return a, nil
}

func parse6(s string) (netip.Addr, error) {
	a, e := netip.ParseAddr(s)
	if e != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("%q is not an IPv6 address", s)
	}
	return a, nil
}

// Parse turns argv (without the program name) into a bounded request. Every
// flag is required unless it has a default below; unknown flags, positional
// arguments and out-of-range values are refused.
func Parse(args []string) (Request, error) {
	if len(args) == 0 {
		return Request{}, errors.New("usage: lab-guest-probe arp|arp-sweep|ipv6|ipv4|udp [flags]")
	}
	r := Request{Command: args[0], Summary: map[string]string{}}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	str := func(name, def string) *string { return fs.String(name, def, "") }
	iface := str("if", "eth0")
	count := fs.Int("count", 1, "")
	var build func() error
	switch r.Command {
	case "arp":
		op, ethSrc, ethDst, sha, spa, tha, tpa := fs.Int("op", 0, ""), str("eth-src", ""), str("eth-dst", Broadcast.String()), str("sha", ""), str("spa", ""), str("tha", "00:00:00:00:00:00"), str("tpa", "")
		build = func() error {
			if *op < 1 || *op > 0xffff || *count < 1 || *count > MaxFrames {
				return fmt.Errorf("--op must be 1..65535 and --count 1..%d", MaxFrames)
			}
			es, e1 := parseMAC(*ethSrc)
			ed, e2 := parseMAC(*ethDst)
			sh, e3 := parseMAC(*sha)
			th, e4 := parseMAC(*tha)
			sp, e5 := parse4(*spa)
			tp, e6 := parse4(*tpa)
			if e := errors.Join(e1, e2, e3, e4, e5, e6); e != nil {
				return e
			}
			body, e := ARP(uint16(*op), sh, sp, th, tp)
			if e != nil {
				return e
			}
			for i := 0; i < *count; i++ {
				r.Frames = append(r.Frames, Frame{Ethernet(ed, es, EtherTypeARP, body), EtherTypeARP})
			}
			return nil
		}
	case "arp-sweep":
		ethSrc, sha, tpa, from := str("eth-src", ""), str("sha", ""), str("tpa", ""), str("from", "")
		build = func() error {
			if *count < 1 || *count > MaxSweep {
				return fmt.Errorf("--count must be 1..%d", MaxSweep)
			}
			es, e1 := parseMAC(*ethSrc)
			sh, e2 := parseMAC(*sha)
			tp, e3 := parse4(*tpa)
			start, e4 := parse4(*from)
			if e := errors.Join(e1, e2, e3, e4); e != nil {
				return e
			}
			a := start
			for i := 0; i < *count; i++ {
				if !a.IsValid() || a == tp {
					return errors.New("--from range wraps or includes --tpa")
				}
				body, e := ARP(1, sh, a, MAC{}, tp)
				if e != nil {
					return e
				}
				r.Frames = append(r.Frames, Frame{Ethernet(Broadcast, es, EtherTypeARP, body), EtherTypeARP})
				a = a.Next()
			}
			return nil
		}
	case "ipv6":
		kind, ethSrc, ethDst, src, dst, target, prefix := str("kind", ""), str("eth-src", ""), str("eth-dst", ""), str("src", ""), str("dst", ""), str("target", ""), str("prefix", "2001:db8:1::/64")
		build = func() error {
			if *count < 1 || *count > MaxFrames {
				return fmt.Errorf("--count must be 1..%d", MaxFrames)
			}
			es, e1 := parseMAC(*ethSrc)
			s, e2 := parse6(*src)
			if e := errors.Join(e1, e2); e != nil {
				return e
			}
			var pkt []byte
			var group netip.Addr
			var e error
			switch *kind {
			case "ra":
				p, pe := netip.ParsePrefix(*prefix)
				if pe != nil || *dst != "" || *target != "" {
					return errors.New("ra takes --prefix and no --dst or --target")
				}
				pkt, e = RouterAdvertisement(s, es, p)
				group = netip.MustParseAddr("ff02::1")
			case "ns":
				t, te := parse6(*target)
				if te != nil || *dst != "" {
					return errors.New("ns takes --target and no --dst")
				}
				pkt, e = NeighborSolicitation(s, t, es)
				group = SolicitedNode(t)
			case "echo":
				d, de := parse6(*dst)
				if de != nil || *target != "" {
					return errors.New("echo takes --dst and no --target")
				}
				pkt, e = EchoRequest6(s, d, 0x6c36, 1)
				if d.IsMulticast() {
					group = d
				}
			default:
				return errors.New("--kind must be ra, ns or echo")
			}
			if e != nil {
				return e
			}
			var ed MAC
			switch {
			case *ethDst != "":
				ed, e = parseMAC(*ethDst)
			case group.IsValid():
				ed = MulticastMAC(group)
			default:
				e = errors.New("--eth-dst is required for a unicast destination")
			}
			if e != nil {
				return e
			}
			for i := 0; i < *count; i++ {
				r.Frames = append(r.Frames, Frame{Ethernet(ed, es, EtherTypeIPv6, pkt), EtherTypeIPv6})
			}
			return nil
		}
	case "ipv4":
		shape, ethSrc, ethDst, src, dst, dport, hop := str("shape", ""), str("eth-src", ""), str("eth-dst", ""), str("src", ""), str("dst", ""), fs.Int("dport", 53, ""), str("lsrr-hop", "")
		build = func() error {
			if *count < 1 || *count > MaxFrames || *dport < 1 || *dport > 0xffff {
				return fmt.Errorf("--count must be 1..%d and --dport 1..65535", MaxFrames)
			}
			es, e1 := parseMAC(*ethSrc)
			ed, e2 := parseMAC(*ethDst)
			s, e3 := parse4(*src)
			d, e4 := parse4(*dst)
			if e := errors.Join(e1, e2, e3, e4); e != nil {
				return e
			}
			if (*shape == "option-lsrr") != (*hop != "") {
				return errors.New("--lsrr-hop is required for option-lsrr and only for it")
			}
			for i := 0; i < *count; i++ {
				pkts, e := IPv4Shape(*shape, s, d, uint16(*dport), uint16(0x4c36+i), *hop)
				if e != nil {
					return e
				}
				for _, p := range pkts {
					r.Frames = append(r.Frames, Frame{Ethernet(ed, es, EtherTypeIPv4, p), EtherTypeIPv4})
				}
			}
			return nil
		}
	case "udp":
		dst, size, rate, duration, prime := str("dst", ""), fs.Int("size", -1, ""), fs.Int("rate", 0, ""), fs.Duration("duration", 0, ""), str("prime-name", "example.com")
		build = func() error {
			t, e := netip.ParseAddrPort(*dst)
			if e != nil || !t.Addr().Is4() || t.Port() == 0 {
				return errors.New("--dst must be <IPv4>:<port>")
			}
			if *size < 0 || *size > MaxUDPSize || *rate < 1 || *rate > MaxUDPRate || *duration < time.Second || *duration > MaxUDPDuration {
				return fmt.Errorf("--size 0..%d, --rate 1..%d and --duration 1s..%s are required", MaxUDPSize, MaxUDPRate, MaxUDPDuration)
			}
			if _, e = DNSQuery(1, *prime); e != nil {
				return errors.New("--prime-name must be a plain DNS name")
			}
			if fs.Lookup("count").Value.String() != "1" {
				return errors.New("udp takes no --count")
			}
			r.UDPTarget, r.UDPSize, r.UDPRate, r.UDPDuration, r.PrimeName = t, *size, *rate, *duration, *prime
			return nil
		}
	default:
		return Request{}, fmt.Errorf("unknown probe %q", r.Command)
	}
	if e := fs.Parse(args[1:]); e != nil {
		return Request{}, e
	}
	if fs.NArg() != 0 {
		return Request{}, errors.New("unexpected positional arguments")
	}
	if !ifName.MatchString(*iface) {
		return Request{}, errors.New("--if must be an interface name")
	}
	r.Interface = *iface
	if e := build(); e != nil {
		return Request{}, e
	}
	fs.Visit(func(f *flag.Flag) { r.Summary[f.Name] = f.Value.String() })
	return r, nil
}

// IPv4Shape builds the packets of one LW6 F-case shape: a UDP datagram to
// dst:dport carrying a DNS query, either whole with an option, or as
// fragments that never reassemble into a normal datagram.
//
//	first-fragment  F2: the first 1480 bytes of a 2008-byte datagram, MF set, no tail
//	overlap         F3: two fragments whose byte ranges overlap by 8 bytes (reassembly drops them)
//	tiny            F3 control: an 8-byte first fragment (the UDP header only), then the
//	                rest; a complete, valid datagram that reassembles like F1
//	option-rr       F4: record route with no slots (IHL 6)
//	option-lsrr     F5: loose source route through hop (IHL 7)
func IPv4Shape(shape string, src, dst netip.Addr, dport, id uint16, hop string) ([][]byte, error) {
	q, e := DNSQuery(id, "example.com")
	if e != nil {
		return nil, e
	}
	h := IPv4Header{Src: src, Dst: dst, Protocol: ProtoUDP, TTL: 64, ID: id}
	one := func(h IPv4Header, payload []byte) ([][]byte, error) {
		p, e := IPv4(h, payload)
		if e != nil {
			return nil, e
		}
		return [][]byte{p}, nil
	}
	switch shape {
	case "option-rr":
		u, e := UDP4(src, dst, sourcePort, dport, q)
		if e != nil {
			return nil, e
		}
		h.Options = []byte{7, 3, 4, 0}
		return one(h, u)
	case "option-lsrr":
		via, e := parse4(hop)
		if e != nil {
			return nil, e
		}
		u, e := UDP4(src, dst, sourcePort, dport, q)
		if e != nil {
			return nil, e
		}
		v := via.As4()
		h.Options = []byte{131, 7, 4, v[0], v[1], v[2], v[3], 0}
		return one(h, u)
	case "first-fragment":
		u, e := UDP4(src, dst, sourcePort, dport, append(q, make([]byte, 2000-len(q))...))
		if e != nil {
			return nil, e
		}
		h.MoreFragments = true
		return one(h, u[:1480])
	case "overlap", "tiny":
		u, e := UDP4(src, dst, sourcePort, dport, append(q, make([]byte, 32-len(q)%8)...))
		if e != nil {
			return nil, e
		}
		cut, second := 16, 8 // overlap: [0,16) then [8,end)
		if shape == "tiny" {
			cut, second = 8, 8 // tiny: [0,8) then [8,end)
		}
		a := h
		a.MoreFragments = true
		p1, e := IPv4(a, u[:cut])
		if e != nil {
			return nil, e
		}
		b := h
		b.FragOffset = uint16(second / 8)
		p2, e := IPv4(b, u[second:])
		if e != nil {
			return nil, e
		}
		return [][]byte{p1, p2}, nil
	}
	return nil, errors.New("--shape must be first-fragment, overlap, tiny, option-rr or option-lsrr")
}

// Digest is the SHA-256 of every frame, in order, each prefixed by its length.
func Digest(frames []Frame) string {
	h := sha256.New()
	for _, f := range frames {
		h.Write([]byte(strconv.Itoa(len(f.Data)) + ":"))
		h.Write(f.Data)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// String formats a MAC as aa:bb:cc:dd:ee:ff.
func (m MAC) String() string { return net.HardwareAddr(m[:]).String() }
