package previeworigin

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	txtOrigin = "https://apps.example.net:8443"
	txtOwner  = "_shapebox-preview.apps.example.net."
	txtPrefix = "shapebox-preview-v1="
)

type txtReply struct {
	change func(*dnsmessage.Message)
	frame  func([]byte) []byte
}

// The addresses are lookup keys only. Each synthetic authority receives a
// complete length-prefixed request over its own in-memory pipe.
func queryCustomerFixture(t *testing.T, ctx context.Context, servers []netip.Addr, replies map[string]txtReply) (string, error) {
	t.Helper()
	var wg sync.WaitGroup
	var seen sync.Map
	dial := func(_ context.Context, network, addr string) (net.Conn, error) {
		reply, ok := replies[addr]
		if _, repeated := seen.LoadOrStore(addr, true); network != "tcp" || !ok || repeated {
			t.Errorf("unexpected dial %s %s", network, addr)
			return nil, ErrInvalid
		}
		client, peer := net.Pipe()
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer peer.Close()
			peer.SetDeadline(time.Now().Add(3 * time.Second))
			var size uint16
			if err := binary.Read(peer, binary.BigEndian, &size); err != nil {
				t.Error(err)
				return
			}
			packet := make([]byte, size)
			if _, err := io.ReadFull(peer, packet); err != nil {
				t.Error(err)
				return
			}
			var q dnsmessage.Message
			want := dnsmessage.Question{Name: dnsmessage.MustNewName(txtOwner), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}
			if err := q.Unpack(packet); err != nil || q.Header != (dnsmessage.Header{ID: q.ID}) ||
				len(q.Questions) != 1 || q.Questions[0] != want ||
				len(q.Answers)+len(q.Authorities)+len(q.Additionals) != 0 {
				t.Error("expected a direct non-recursive IN TXT query", err)
				return
			}
			q.Response, q.Authoritative = true, true
			q.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: want.Name, Class: want.Class},
				Body:   &dnsmessage.TXTResource{TXT: []string{txtPrefix, strings.Repeat("a", 64)}},
			}}
			if reply.change != nil {
				reply.change(&q)
			}
			body, err := q.Pack()
			if err != nil {
				t.Error(err)
				return
			}
			frame := append(binary.BigEndian.AppendUint16(nil, uint16(len(body))), body...)
			if reply.frame != nil {
				frame = reply.frame(frame)
			}
			// A refused or cancelled exchange can close before the write.
			peer.Write(frame)
		}()
		return client, nil
	}
	got, err := readCustomerTXT(ctx, txtOrigin, servers, dial)
	wg.Wait()
	if err == nil {
		for addr := range replies {
			if _, ok := seen.Load(addr); !ok {
				t.Errorf("skipped authority %s", addr)
			}
		}
	}
	return got, err
}

func TestCustomerTXTAuthorities(t *testing.T) {
	servers := []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("2606:4700:4700::1111")}
	const first, second = "1.1.1.1:53", "[2606:4700:4700::1111]:53"
	value := txtPrefix + strings.Repeat("a", 64)
	replies := map[string]txtReply{
		first: {},
		second: {change: func(m *dnsmessage.Message) {
			upper := dnsmessage.MustNewName(strings.ToUpper(txtOwner))
			m.Questions[0].Name, m.Answers[0].Header.Name = upper, upper
			m.Answers[0].Body = &dnsmessage.TXTResource{TXT: []string{value}}
		}},
	}
	if got, err := queryCustomerFixture(t, t.Context(), servers, replies); err != nil || got != value {
		t.Fatal("expected unanimous TXT value", err)
	}
	replies[second] = txtReply{change: func(m *dnsmessage.Message) {
		m.Answers[0].Body = &dnsmessage.TXTResource{TXT: []string{txtPrefix + strings.Repeat("b", 64)}}
	}}
	if got, err := queryCustomerFixture(t, t.Context(), servers, replies); err != ErrInvalid || got != "" {
		t.Fatal("accepted disagreement")
	}
}

func TestCustomerTXTRefusals(t *testing.T) {
	other := dnsmessage.MustNewName("other.example.net.")
	servers := []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	refuse := func(t *testing.T, r txtReply) {
		t.Helper()
		got, err := queryCustomerFixture(t, t.Context(), servers, map[string]txtReply{"1.1.1.1:53": r})
		if err != ErrInvalid || got != "" {
			t.Fatal("expected redacted refusal", err)
		}
	}
	for name, change := range map[string]func(*dnsmessage.Message){
		"id":                 func(m *dnsmessage.Message) { m.ID++ },
		"not response":       func(m *dnsmessage.Message) { m.Response = false },
		"opcode":             func(m *dnsmessage.Message) { m.OpCode++ },
		"not authoritative":  func(m *dnsmessage.Message) { m.Authoritative = false },
		"truncated":          func(m *dnsmessage.Message) { m.Truncated = true },
		"refused":            func(m *dnsmessage.Message) { m.RCode = dnsmessage.RCodeRefused },
		"question":           func(m *dnsmessage.Message) { m.Questions[0].Name = other },
		"question class":     func(m *dnsmessage.Message) { m.Questions[0].Class++ },
		"question type":      func(m *dnsmessage.Message) { m.Questions[0].Type = dnsmessage.TypeA },
		"duplicate question": func(m *dnsmessage.Message) { m.Questions = append(m.Questions, m.Questions[0]) },
		"answer name":        func(m *dnsmessage.Message) { m.Answers[0].Header.Name = other },
		"answer class":       func(m *dnsmessage.Message) { m.Answers[0].Header.Class++ },
		"missing answer":     func(m *dnsmessage.Message) { m.Answers = nil },
		"duplicate answer":   func(m *dnsmessage.Message) { m.Answers = append(m.Answers, m.Answers[0]) },
		"authority":          func(m *dnsmessage.Message) { m.Authorities = m.Answers },
		"additional":         func(m *dnsmessage.Message) { m.Additionals = m.Answers },
		"alias":              func(m *dnsmessage.Message) { m.Answers[0].Body = &dnsmessage.CNAMEResource{CNAME: other} },
		"bad prefix":         func(m *dnsmessage.Message) { m.Answers[0].Body.(*dnsmessage.TXTResource).TXT[0] = "other=" },
		"short":              func(m *dnsmessage.Message) { m.Answers[0].Body.(*dnsmessage.TXTResource).TXT[1] = "abc" },
		"uppercase": func(m *dnsmessage.Message) {
			m.Answers[0].Body.(*dnsmessage.TXTResource).TXT[1] = strings.Repeat("A", 64)
		},
		"nonhex": func(m *dnsmessage.Message) {
			m.Answers[0].Body.(*dnsmessage.TXTResource).TXT[1] = strings.Repeat("g", 64)
		},
	} {
		t.Run(name, func(t *testing.T) { refuse(t, txtReply{change: change}) })
	}
	for name, frame := range map[string]func([]byte) []byte{
		"partial length": func(b []byte) []byte { return b[:1] },
		"partial body":   func(b []byte) []byte { return b[:len(b)-1] },
		"empty":          func([]byte) []byte { return []byte{0, 0} },
		"oversized":      func([]byte) []byte { return []byte{16, 1} },
		"malformed TXT":  func(b []byte) []byte { b[len(b)-65] = 100; return b },
		"trailing data": func(b []byte) []byte {
			binary.BigEndian.PutUint16(b, uint16(len(b)-1))
			return append(b, 0)
		},
	} {
		t.Run(name, func(t *testing.T) { refuse(t, txtReply{frame: frame}) })
	}
}

func TestCustomerTXTAddressPolicy(t *testing.T) {
	public := netip.MustParseAddr("1.1.1.1")
	noDial := func(context.Context, string, string) (net.Conn, error) {
		t.Error("dialed before validating complete server set and origin")
		return nil, ErrInvalid
	}
	refuse := func(origin string, servers []netip.Addr) {
		t.Helper()
		if got, err := readCustomerTXT(t.Context(), origin, servers, noDial); got != "" || err != ErrInvalid {
			t.Errorf("accepted %q %v", origin, servers)
		}
	}
	for _, origin := range []string{"http://apps.example.net", txtOrigin + "/", "https://co.uk"} {
		refuse(origin, []netip.Addr{public})
	}
	refuse(txtOrigin, nil)
	refuse(txtOrigin, []netip.Addr{public, {}})
	refuse(txtOrigin, []netip.Addr{public, public})
	var many []netip.Addr
	for ip := public; len(many) < 9; ip = ip.Next() {
		many = append(many, ip)
	}
	refuse(txtOrigin, many)
	for _, addr := range []string{
		"0.0.0.0", "0.1.2.3", "10.1.2.3", "127.0.0.1", "169.254.1.2", "100.64.0.1",
		"192.0.0.1", "192.0.2.1", "192.88.99.1", "198.18.0.1", "198.51.100.1",
		"203.0.113.1", "224.0.0.1", "240.0.0.1", "::", "::1", "fc00::1", "fe80::1",
		"::ffff:8.8.8.8", "64:ff9b::1", "2001::1", "2001:db8::1", "2002::1",
		"3fff::1", "2606:4700:4700::1111%zone",
	} {
		refuse(txtOrigin, []netip.Addr{public, netip.MustParseAddr(addr)})
	}
}

func TestCustomerTXTCancellation(t *testing.T) {
	servers := []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := queryCustomerFixture(t, ctx, servers, nil); got != "" || !errors.Is(err, context.Canceled) {
		t.Fatal("expected cancellation before dial", err)
	}

	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	replies := map[string]txtReply{"1.1.1.1:53": {frame: func(b []byte) []byte {
		cancel()
		return b
	}}}
	if got, err := queryCustomerFixture(t, ctx, servers, replies); got != "" || !errors.Is(err, context.Canceled) {
		t.Fatal("accepted response after cancellation", err)
	}
}

func TestCustomerTXTStalledAuthority(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancel()
	client, peer := net.Pipe()
	defer peer.Close()
	defer client.Close()
	drained := make(chan error, 1)
	go func() {
		// Drain the query without ever returning a response.
		_, err := io.Copy(io.Discard, peer)
		drained <- err
	}()
	start := time.Now()
	got, err := readCustomerTXT(ctx, txtOrigin, []netip.Addr{netip.MustParseAddr("1.1.1.1")}, func(context.Context, string, string) (net.Conn, error) { return client, nil })
	if err == nil || got != "" || time.Since(start) > 2*time.Second {
		t.Fatal("stalled response escaped caller budget", err)
	}
	select {
	case err := <-drained:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("connection not closed")
	}
}
