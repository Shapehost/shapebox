package desktoprfb

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestdesktop"
)

func fuzzServerInit(width, height uint16, name string) []byte {
	b := make([]byte, 24)
	binary.BigEndian.PutUint16(b, width)
	binary.BigEndian.PutUint16(b[2:], height)
	copy(b[4:20], pixelFormat)
	binary.BigEndian.PutUint32(b[20:], uint32(len(name)))
	return append(b, name...)
}

func fuzzRawUpdate(x, y, w, h uint16, fill byte) []byte {
	b := []byte{0, 0, 0, 1}
	r := make([]byte, 12)
	binary.BigEndian.PutUint16(r, x)
	binary.BigEndian.PutUint16(r[2:], y)
	binary.BigEndian.PutUint16(r[4:], w)
	binary.BigEndian.PutUint16(r[6:], h)
	b = append(b, r...)
	return append(b, bytes.Repeat([]byte{fill}, int(w)*int(h)*4)...)
}

// checkServerOutput re-parses what copyServer forwarded to the browser. It
// may end inside one message (the guest stream ended there) but every
// forwarded header must already satisfy the contract.
func checkServerOutput(t *testing.T, out []byte, width, height uint16) {
	t.Helper()
	budget := uint64(width) * uint64(height) * 4
	for pos := 0; pos < len(out); {
		switch out[pos] {
		case 2:
			pos++
		case 0:
			if len(out)-pos < 4 {
				t.Fatalf("partial update header forwarded at %d", pos)
			}
			count := binary.BigEndian.Uint16(out[pos+2:])
			if out[pos+1] != 0 || count > 256 {
				t.Fatalf("forwarded update header %x", out[pos:pos+4])
			}
			pos += 4
			var total uint64
			for i := uint16(0); i < count && pos < len(out); i++ {
				if len(out)-pos < 12 {
					t.Fatalf("partial rectangle header forwarded at %d", pos)
				}
				r := out[pos : pos+12]
				x, y := uint32(binary.BigEndian.Uint16(r)), uint32(binary.BigEndian.Uint16(r[2:]))
				w, h := uint32(binary.BigEndian.Uint16(r[4:])), uint32(binary.BigEndian.Uint16(r[6:]))
				n := uint64(w) * uint64(h) * 4
				if w == 0 || h == 0 || x+w > uint32(width) || y+h > uint32(height) || binary.BigEndian.Uint32(r[8:]) != 0 || total+n > budget {
					t.Fatalf("forwarded rectangle %x outside %dx%d (total %d)", r, width, height, total)
				}
				total += n
				pos += 12
				if uint64(len(out)-pos) < n {
					return
				}
				pos += int(n)
			}
		default:
			t.Fatalf("forwarded server message type %d", out[pos])
		}
	}
}

// FuzzServerStream feeds guest RFB server messages to the forwarding parser.
// The guest is untrusted: the relay may only forward a byte-identical prefix
// of what it read, only Raw updates and Bell, rectangles inside the signed
// geometry, at most one framebuffer of pixels per update, with a fixed buffer.
func FuzzServerStream(f *testing.F) {
	f.Add(append([]byte{2}, fuzzRawUpdate(0, 0, 2, 2, 7)...), false)
	f.Add(fuzzRawUpdate(1279, 799, 1, 1, 1), false)
	f.Add(fuzzRawUpdate(0, 1279, 720, 1, 1), true)
	f.Add([]byte{0, 0, 1, 1}, false)
	f.Add([]byte{0, 0, 0, 1, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0}, false)
	f.Add([]byte{3}, false)
	f.Fuzz(func(t *testing.T, in []byte, android bool) {
		width, height := uint16(1280), uint16(800)
		if android {
			width, height = 720, 1280
		}
		var out bytes.Buffer
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		err := copyServer(&out, bytes.NewReader(in), width, height)
		runtime.ReadMemStats(&after)
		if err == nil {
			t.Fatal("stream ended without an error")
		}
		if !bytes.HasPrefix(in, out.Bytes()) {
			t.Fatal("forwarded bytes are not a prefix of the guest stream")
		}
		// out grows to at most len(in); the parser itself uses fixed arrays.
		if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 3*uint64(len(in))+(128<<10) {
			t.Fatalf("allocated %d bytes for %d input bytes", alloc, len(in))
		}
		checkServerOutput(t, out.Bytes(), width, height)
	})
}

// FuzzClientStream feeds browser RFB client messages to the forwarding
// parser. View mode never forwards key or pointer events; SetEncodings is
// always rewritten to Raw only; every forwarded message is complete, of an
// allowed type, and within the geometry.
func FuzzClientStream(f *testing.F) {
	f.Add(append([]byte{0, 0, 0, 0}, clientPixelFormat...), true)
	f.Add([]byte{2, 0, 0, 2, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0x21}, false)
	f.Add([]byte{3, 1, 0, 0, 0, 0, 5, 0, 3, 32}, false)
	f.Add([]byte{4, 1, 0, 0, 0, 0, 0, 0x61, 5, 0, 0, 10, 0, 10}, true)
	f.Add([]byte{6, 0, 0, 0, 0, 0, 0, 1, 'x'}, true)
	f.Fuzz(func(t *testing.T, in []byte, control bool) {
		mode := ModeView
		if control {
			mode = ModeControl
		}
		var out bytes.Buffer
		if copyClient(&out, bytes.NewReader(in), mode, 1280, 800) == nil {
			t.Fatal("stream ended without an error")
		}
		if out.Len() > 2*len(in)+8 {
			t.Fatalf("forwarded %d bytes for %d input bytes", out.Len(), len(in))
		}
		b := out.Bytes()
		for pos := 0; pos < len(b); {
			size := map[byte]int{0: 20, 2: 8, 3: 10, 4: 8, 5: 6}[b[pos]]
			if size == 0 || len(b)-pos < size {
				t.Fatalf("forwarded type %d with %d bytes left", b[pos], len(b)-pos)
			}
			m := b[pos : pos+size]
			switch m[0] {
			case 0:
				if !bytes.Equal(m[4:20], clientPixelFormat) {
					t.Fatal("forwarded another pixel format")
				}
			case 2:
				if !bytes.Equal(m, []byte{2, 0, 0, 1, 0, 0, 0, 0}) {
					t.Fatalf("forwarded encodings %x", m)
				}
			case 3:
				x, y := uint32(binary.BigEndian.Uint16(m[2:])), uint32(binary.BigEndian.Uint16(m[4:]))
				w, h := uint32(binary.BigEndian.Uint16(m[6:])), uint32(binary.BigEndian.Uint16(m[8:]))
				if w == 0 || h == 0 || x+w > 1280 || y+h > 800 {
					t.Fatalf("forwarded update request %x", m)
				}
			case 4, 5:
				if !control {
					t.Fatalf("view mode forwarded input type %d", m[0])
				}
			}
			pos += size
		}
	})
}

type fuzzPeer struct {
	io.Reader
	io.Writer
}

// FuzzHandshake feeds both sides of the RFB handshake. The relay must expose
// each guest stage to the browser only after validating it, so what reaches
// the browser is a prefix of the guest stream and what reaches the guest is a
// prefix of the browser stream; the desktop name is bounded at 128 bytes and
// an accepted geometry matches the limits or the signed policy.
func FuzzHandshake(f *testing.F) {
	browser := append(append([]byte{}, version...), 1, 1)
	guest := append(append(append([]byte{}, version...), 1, 1, 0, 0, 0, 0), fuzzServerInit(1280, 800, "desk")...)
	f.Add(browser, guest, false)
	f.Add(browser, append(append(append([]byte{}, version...), 1, 1, 0, 0, 0, 0), fuzzServerInit(720, 1280, "")...), true)
	f.Add(browser, append(append(append([]byte{}, version...), 1, 1, 0, 0, 0, 0), fuzzServerInit(1280, 800, "")[:20]...), false)
	f.Fuzz(func(t *testing.T, fromBrowser, fromGuest []byte, android bool) {
		var toBrowser, toGuest bytes.Buffer
		var policy *guestdesktop.Policy
		if android {
			p := guestdesktop.AndroidPolicy()
			policy = &p
		}
		width, height, err := handshakePolicy(fuzzPeer{bytes.NewReader(fromBrowser), &toBrowser}, fuzzPeer{bytes.NewReader(fromGuest), &toGuest}, policy)
		if !bytes.HasPrefix(fromGuest, toBrowser.Bytes()) {
			t.Fatal("browser saw guest bytes that were not a validated prefix")
		}
		if !bytes.HasPrefix(fromBrowser, toGuest.Bytes()) {
			t.Fatal("guest saw browser bytes that were not a prefix")
		}
		if err != nil {
			return
		}
		if policy != nil {
			if width != policy.Width || height != policy.Height {
				t.Fatalf("accepted %dx%d for policy %dx%d", width, height, policy.Width, policy.Height)
			}
		} else if width == 0 || height == 0 || width > 1280 || height > 800 {
			t.Fatalf("accepted geometry %dx%d", width, height)
		}
		out := toBrowser.Bytes()
		if len(out) < 12+2+4+24 || len(out) > 12+2+4+24+128 {
			t.Fatalf("handshake forwarded %d bytes", len(out))
		}
	})
}

// FuzzRelay runs the complete relay over in-memory connections. Whatever the
// two peers send, and whenever authority is cancelled, Relay must return,
// close both transports and leave no goroutine behind.
func FuzzRelay(f *testing.F) {
	browser := append(append([]byte{}, version...), 1, 1)
	browser = append(browser, 3, 0, 0, 0, 0, 0, 0, 10, 0, 10)
	guest := append(append(append([]byte{}, version...), 1, 1, 0, 0, 0, 0), fuzzServerInit(1280, 800, "desk")...)
	guest = append(guest, fuzzRawUpdate(0, 0, 1, 1, 9)...)
	f.Add(browser, guest, true, uint8(0))
	f.Add(browser, guest, false, uint8(3))
	f.Add([]byte{}, []byte("RFB 003.007\n"), false, uint8(0))
	f.Fuzz(func(t *testing.T, fromBrowser, fromGuest []byte, control bool, cancelAfter uint8) {
		mode := ModeView
		if control {
			mode = ModeControl
		}
		browserEnd, client := net.Pipe()
		server, guestEnd := net.Pipe()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- Relay(ctx, client, server, mode) }()
		helpers := make(chan struct{}, 4)
		feed := func(c net.Conn, b []byte) {
			defer func() { helpers <- struct{}{} }()
			c.SetWriteDeadline(time.Now().Add(2 * time.Second))
			c.Write(b)
			c.Close()
		}
		drain := func(c net.Conn) {
			defer func() { helpers <- struct{}{} }()
			io.Copy(io.Discard, c)
		}
		go feed(browserEnd, fromBrowser)
		go feed(guestEnd, fromGuest)
		go drain(browserEnd)
		go drain(guestEnd)
		if cancelAfter%4 == 3 {
			cancel()
		}
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			t.Fatal("relay did not return")
		}
		browserEnd.Close()
		guestEnd.Close()
		for i := 0; i < 4; i++ {
			select {
			case <-helpers:
			case <-time.After(5 * time.Second):
				t.Fatal("peer helper did not finish after relay returned")
			}
		}
		// Relay closed its transports: writing to them must fail now.
		if _, e := client.Write([]byte{0}); e == nil {
			t.Fatal("client transport still open")
		}
		if _, e := server.Write([]byte{0}); e == nil {
			t.Fatal("server transport still open")
		}
		// Count goroutines still running relay code or this target's peer
		// helpers. A plain NumGoroutine comparison races with the fuzz
		// framework's own per-input goroutines.
		deadline := time.Now().Add(2 * time.Second)
		for relayGoroutines() > 0 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if n := relayGoroutines(); n > 0 {
			t.Fatalf("%d relay goroutines left after Relay returned:\n%s", n, allStacks())
		}
	})
}

func allStacks() string {
	buf := make([]byte, 1<<20)
	return string(buf[:runtime.Stack(buf, true)])
}

// relayGoroutines counts goroutines, other than the caller, whose stack is in
// Relay, its forwarding workers or FuzzRelay's peer helpers.
func relayGoroutines() int {
	stacks := strings.Split(allStacks(), "\n\n")
	n := 0
	for _, g := range stacks[1:] {
		if strings.Contains(g, "desktoprfb.relay") || strings.Contains(g, "desktoprfb.copyClient") || strings.Contains(g, "desktoprfb.copyServer") || strings.Contains(g, "desktoprfb.FuzzRelay.func") {
			n++
		}
	}
	return n
}
