package decoderobserver

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

var transportDigest = strings.Repeat("a", 64)
var privateStreamError = errors.New("private peer diagnostic")

type transportPeer struct {
	io.Reader
	sent                        bytes.Buffer
	readDeadline, writeDeadline time.Time
	readErr, writeErr           error
	short, closed               bool
}

func (p *transportPeer) SetReadDeadline(d time.Time) error {
	p.readDeadline = d
	return p.readErr
}

func (p *transportPeer) SetWriteDeadline(d time.Time) error {
	p.writeDeadline = d
	return p.writeErr
}

func (p *transportPeer) Close() error {
	p.closed = true
	return nil
}

func (p *transportPeer) Write(b []byte) (int, error) {
	if p.short {
		b = b[:len(b)-1]
	}
	n, _ := p.sent.Write(b)
	return n, p.writeErr
}

func openTestTransport(t *testing.T, peer *transportPeer) *transport {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	tr, err := newTransport(peer, peer, deadline)
	if err != nil || peer.readDeadline != deadline || peer.writeDeadline != deadline {
		t.Fatal("expected one absolute deadline on both streams", err)
	}
	t.Cleanup(func() {
		if peer.closed || peer.readDeadline != deadline || peer.writeDeadline != deadline {
			t.Error("transport closed caller stream or changed deadline")
		}
	})
	return tr
}

func TestTransportSetup(t *testing.T) {
	peer := &transportPeer{}
	future := time.Now().Add(time.Minute)
	for _, tc := range []struct {
		in       Reader
		out      Writer
		deadline time.Time
	}{
		{nil, peer, future},
		{peer, nil, future},
		{peer, peer, time.Time{}},
		{peer, peer, time.Now().Add(-time.Second)},
		{&transportPeer{readErr: privateStreamError}, peer, future},
		{peer, &transportPeer{writeErr: privateStreamError}, future},
	} {
		if tr, err := newTransport(tc.in, tc.out, tc.deadline); tr != nil || err != errTransport {
			t.Fatal("invalid transport setup did not fail privately")
		}
	}
}

func TestTransportExactExchange(t *testing.T) {
	for _, fragmented := range []bool{false, true} {
		replies := &bytes.Buffer{}
		peer := &transportPeer{Reader: replies}
		if fragmented {
			peer.Reader = iotest.OneByteReader(replies)
		}
		tr := openTestTransport(t, peer)
		var frames bytes.Buffer
		for _, boundary := range []string{"ready", "begin", "write", "seal"} {
			var frame []byte
			if boundary != "ready" {
				frame = []byte("{}\n")
				if boundary == "write" {
					frame = []byte("{" + strings.Repeat(" ", 65533) + "}\n")
				}
			}
			frames.Write(frame)
			replies.WriteString(boundary + " " + transportDigest + "\nnext")
			if err := tr.exchange(boundary, transportDigest, frame); err != nil {
				t.Fatal(boundary, err)
			}
			if !bytes.Equal(peer.sent.Bytes(), frames.Bytes()) || replies.String() != "next" {
				t.Fatal("incorrect frame or reply overread", boundary)
			}
			replies.Reset()
		}
	}
}

func TestTransportRejectsFramingBeforeIO(t *testing.T) {
	empty := openTestTransport(t, &transportPeer{})
	if empty.exchange("begin", transportDigest, nil) != errTransport || empty.exchange("ready", transportDigest, []byte{}) != errTransport {
		t.Fatal("only ready accepts a nil frame and requires one")
	}
	for _, tc := range []struct {
		name  string
		frame string
	}{
		{"ready", "{}\n"}, {"other", "{}\n"}, {"write", ""}, {"write", "\n"},
		{"write", "{}"}, {"write", "{}\r\n"}, {"write", "{}\n{}\n"},
		{"write", "{" + strings.Repeat(" ", 65534) + "}\n"},
	} {
		replies := strings.NewReader("unread")
		peer := &transportPeer{Reader: replies}
		tr := openTestTransport(t, peer)
		if err := tr.exchange(tc.name, transportDigest, []byte(tc.frame)); err != errTransport || peer.sent.Len() != 0 || replies.Len() != len("unread") {
			t.Fatal("invalid frame reached stream", tc.name, len(tc.frame))
		}
	}
}

type transportReadFunc func([]byte) (int, error)

func (f transportReadFunc) Read(b []byte) (int, error) { return f(b) }

func TestTransportRefusesUnconfirmedReceipts(t *testing.T) {
	reply := "write " + transportDigest + "\n"
	for name, input := range map[string]io.Reader{
		"short":          strings.NewReader(strings.TrimSuffix(reply, "\n")),
		"wrong boundary": strings.NewReader("begin " + transportDigest + "\n"),
		"wrong command":  strings.NewReader("write " + strings.Repeat("b", 64) + "\n"),
		"extra byte":     strings.NewReader("write " + transportDigest + "x\n"),
		"no progress":    transportReadFunc(func([]byte) (int, error) { return 0, nil }),
		"read error":     iotest.ErrReader(privateStreamError),
		"final error":    transportReadFunc(func(b []byte) (int, error) { return copy(b, reply), privateStreamError }),
	} {
		t.Run(name, func(t *testing.T) {
			tr := openTestTransport(t, &transportPeer{Reader: input})
			if err := tr.exchange("write", transportDigest, []byte("{}\n")); err != errTransport {
				t.Fatal("unconfirmed receipt did not fail privately")
			}
		})
	}
	for _, short := range []bool{false, true} {
		input := strings.NewReader(reply)
		peer := &transportPeer{Reader: input, short: short}
		tr := openTestTransport(t, peer)
		if !short {
			peer.writeErr = privateStreamError
		}
		if err := tr.exchange("write", transportDigest, []byte("{}\n")); err != errTransport || input.Len() != len(reply) {
			t.Fatal("failed frame consumed reply or exposed stream error")
		}
	}
}

func TestTransportStalledPeer(t *testing.T) {
	for _, boundary := range []string{"ready", "begin"} {
		t.Run(boundary, func(t *testing.T) {
			local, peer := net.Pipe()
			defer local.Close()
			defer peer.Close()
			// Bound the test itself even if the transport stops setting deadlines.
			watchdog := time.AfterFunc(3*time.Second, func() { peer.Close() })
			defer watchdog.Stop()
			deadline := time.Now().Add(100 * time.Millisecond)
			tr, err := newTransport(local, local, deadline)
			if err != nil {
				t.Fatal(err)
			}
			var frame []byte
			if boundary == "begin" {
				frame = []byte("{}\n")
			}
			if err := tr.exchange(boundary, transportDigest, frame); err != errTransport || time.Now().Before(deadline) || !watchdog.Stop() {
				t.Fatal("stalled peer did not fail at the transport deadline")
			}
		})
	}
}
