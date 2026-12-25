package previeworigin

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

var customerTXTValue = regexp.MustCompile(`^shapebox-preview-v1=[0-9a-f]{64}$`)

// IsGlobalUnicast also accepts shared, documentation and reserved space.
// Limit IPv6 to the global allocation, excluding special-purpose blocks
// including transition mechanisms that embed an IPv4 destination.
var customerDNSExcluded = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

func customerDNSAddress(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Is4In6() || ip.Zone() != "" ||
		(ip.Is6() && !netip.MustParsePrefix("2000::/3").Contains(ip)) {
		return false
	}
	for _, block := range customerDNSExcluded {
		if block.Contains(ip) {
			return false
		}
	}
	return true
}

// ValidCustomerDNSServers applies the direct TXT reader's address policy
// without making a network request. The operator must independently verify
// the delegation and completeness of the reviewed set.
func ValidCustomerDNSServers(servers []netip.Addr) bool {
	if len(servers) == 0 || len(servers) > 8 {
		return false
	}
	seen := make(map[netip.Addr]bool, len(servers))
	for _, ip := range servers {
		if !customerDNSAddress(ip) || seen[ip] {
			return false
		}
		seen[ip] = true
	}
	return true
}

// CustomerTXTName returns the canonical control owner without a trailing dot.
// A custom HTTPS port is bound in the challenge value, never in the owner.
func CustomerTXTName(origin string) (string, error) {
	base, err := canonical(origin)
	if err != nil {
		return "", ErrInvalid
	}
	if _, err = previewSite(base.Hostname()); err != nil {
		return "", ErrInvalid
	}
	return "_shapebox-preview." + base.Hostname(), nil
}

// ReadCustomerTXT asks each independently approved authoritative address for
// the same direct TXT record. The operator must supply the complete server
// set. This comparison cannot authenticate delegation or establish DNSSEC.
func ReadCustomerTXT(ctx context.Context, origin string, servers []netip.Addr) (string, error) {
	return readCustomerTXT(ctx, origin, servers, (&net.Dialer{}).DialContext)
}

func readCustomerTXT(ctx context.Context, origin string, servers []netip.Addr, dial func(context.Context, string, string) (net.Conn, error)) (string, error) {
	if ctx == nil || dial == nil || !ValidCustomerDNSServers(servers) {
		return "", ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	owner, err := CustomerTXTName(origin)
	if err != nil {
		return "", err
	}
	qname, err := dnsmessage.NewName(owner + ".")
	if err != nil {
		return "", ErrInvalid
	}
	endpoints := make([]string, 0, len(servers))
	for _, ip := range servers {
		endpoints = append(endpoints, netip.AddrPortFrom(ip, 53).String())
	}
	var value string
	for _, endpoint := range endpoints {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		conn, err := dial(ctx, "tcp", endpoint)
		if err != nil || conn == nil {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			return "", ErrInvalid
		}
		got, err := customerTXTExchange(ctx, conn, qname)
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if err != nil || (value != "" && value != got) {
			return "", ErrInvalid
		}
		value = got
	}
	return value, nil
}

func customerTXTExchange(ctx context.Context, conn net.Conn, name dnsmessage.Name) (string, error) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return "", ErrInvalid
	}
	var id [2]byte
	rand.Read(id[:])
	req := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:])},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}},
	}
	frame, err := req.AppendPack([]byte{0, 0})
	if err != nil {
		return "", ErrInvalid
	}
	binary.BigEndian.PutUint16(frame, uint16(len(frame)-2))
	if n, err := conn.Write(frame); err != nil || n != len(frame) {
		return "", ErrInvalid
	}
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return "", ErrInvalid
	}
	length := int(binary.BigEndian.Uint16(size[:]))
	if length < 12 || length > 4096 {
		return "", ErrInvalid
	}
	raw := make([]byte, length)
	if _, err := io.ReadFull(conn, raw); err != nil {
		return "", ErrInvalid
	}

	// Require exactly one question and answer, with no referral, extra
	// addresses, aliases or extensions. Check counts before unpacking.
	if binary.BigEndian.Uint64(raw[4:12]) != 0x0001000100000000 || raw[3]&0x40 != 0 {
		return "", ErrInvalid
	}
	var m dnsmessage.Message
	if err := m.Unpack(raw); err != nil || m.ID != req.ID || !m.Response || m.OpCode != 0 || !m.Authoritative || m.Truncated ||
		m.RecursionDesired || m.CheckingDisabled || m.RCode != dnsmessage.RCodeSuccess {
		return "", ErrInvalid
	}
	q, a := m.Questions[0], m.Answers[0]
	if q.Class != dnsmessage.ClassINET || q.Type != dnsmessage.TypeTXT || !equalDNSOwner(q.Name, name) ||
		a.Header.Class != dnsmessage.ClassINET || !equalDNSOwner(a.Header.Name, name) {
		return "", ErrInvalid
	}
	txt, ok := a.Body.(*dnsmessage.TXTResource)
	if !ok || !completeTXTFrame(raw, frame[2:], a.Header.Length) {
		return "", ErrInvalid
	}
	value := strings.Join(txt.TXT, "")
	if !customerTXTValue.MatchString(value) {
		return "", ErrInvalid
	}
	return value, nil
}

// DNS case folding applies only to ASCII letters.
func equalDNSOwner(got, want dnsmessage.Name) bool {
	if got.Length != want.Length {
		return false
	}
	for i, b := range got.Data[:got.Length] {
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if b != want.Data[i] {
			return false
		}
	}
	return true
}

// Unpack permits trailing bytes. Require the exact wire question followed
// by one answer. Its owner can end with a compression pointer to the
// corresponding label of the question. The decoded names already match.
func completeTXTFrame(raw, query []byte, rdlength uint16) bool {
	const header = 12
	if len(raw) < len(query) || !bytes.EqualFold(raw[header:len(query)], query[header:]) {
		return false
	}
	start := len(query)
	for pos := start; pos < len(raw); {
		n := raw[pos]
		switch {
		case n == 0:
			pos++
		case n&0xc0 == 0xc0:
			if pos+2 > len(raw) || int(binary.BigEndian.Uint16(raw[pos:])&0x3fff) != header+pos-start {
				return false
			}
			pos += 2
		case n <= 63:
			pos += 1 + int(n)
			continue
		default:
			return false
		}
		// TYPE, CLASS, TTL and RDLENGTH precede the final payload.
		return pos+10+int(rdlength) == len(raw)
	}
	return false
}
