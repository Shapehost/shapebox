package desktoprfb

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func testPixelFormat() []byte { return []byte{32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0} }
func testRead(c net.Conn, n int) ([]byte, error) {
	b := make([]byte, n)
	_, e := io.ReadFull(c, b)
	return b, e
}
func testWrite(c net.Conn, b []byte) error { _, e := c.Write(b); return e }
func testBrowserHandshake(c net.Conn) error {
	if _, e := testRead(c, 12); e != nil {
		return e
	}
	if e := testWrite(c, []byte("RFB 003.008\n")); e != nil {
		return e
	}
	if _, e := testRead(c, 2); e != nil {
		return e
	}
	if e := testWrite(c, []byte{1}); e != nil {
		return e
	}
	if _, e := testRead(c, 4); e != nil {
		return e
	}
	if e := testWrite(c, []byte{1}); e != nil {
		return e
	}
	h, e := testRead(c, 24)
	if e != nil {
		return e
	}
	_, e = testRead(c, int(binary.BigEndian.Uint32(h[20:])))
	return e
}
func testServerHandshake(c net.Conn) error {
	if e := testWrite(c, []byte("RFB 003.008\n")); e != nil {
		return e
	}
	if _, e := testRead(c, 12); e != nil {
		return e
	}
	if e := testWrite(c, []byte{1, 1}); e != nil {
		return e
	}
	if _, e := testRead(c, 1); e != nil {
		return e
	}
	if e := testWrite(c, []byte{0, 0, 0, 0}); e != nil {
		return e
	}
	if _, e := testRead(c, 1); e != nil {
		return e
	}
	init := make([]byte, 24)
	binary.BigEndian.PutUint16(init, 1280)
	binary.BigEndian.PutUint16(init[2:], 800)
	copy(init[4:20], testPixelFormat())
	return testWrite(c, init)
}
func testRelay(t *testing.T, mode Mode) (net.Conn, net.Conn, context.CancelFunc, <-chan error) {
	t.Helper()
	browser, client := net.Pipe()
	server, display := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Relay(ctx, client, server, mode) }()
	t.Cleanup(func() { cancel(); browser.Close(); display.Close() })
	errs := make(chan error, 2)
	go func() { errs <- testBrowserHandshake(browser) }()
	go func() { errs <- testServerHandshake(display) }()
	for i := 0; i < 2; i++ {
		select {
		case e := <-errs:
			if e != nil {
				t.Fatal("handshake", e)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("handshake blocked")
		}
	}
	return browser, display, cancel, done
}
func testForward(t *testing.T, from, to net.Conn, payload, want []byte) {
	t.Helper()
	written := make(chan error, 1)
	go func() { written <- testWrite(from, payload) }()
	to.SetReadDeadline(time.Now().Add(time.Second))
	got, e := testRead(to, len(want))
	to.SetReadDeadline(time.Time{})
	if e != nil || string(got) != string(want) {
		t.Fatalf("forward: got %x want %x err %v", got, want, e)
	}
	select {
	case e = <-written:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("input writer leaked")
	}
}
func testStopped(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("relay did not join after cancellation/error")
	}
}
func TestRelayNegotiationAndRawFramebuffer(t *testing.T) {
	browser, display, cancel, done := testRelay(t, ModeView)
	// Exact SetPixelFormat emitted by the pinned noVNC 1.7.0 client.
	pixel := []byte{0, 0, 0, 0, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 0, 8, 16, 0, 0, 0}
	testForward(t, browser, display, pixel, pixel)
	enc := []byte{2, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 5}
	testForward(t, browser, display, enc, []byte{2, 0, 0, 1, 0, 0, 0, 0})
	request := []byte{3, 0, 0, 0, 0, 0, 0, 1, 0, 1}
	testForward(t, browser, display, request, request)
	frame := []byte{0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 1, 2, 3, 0}
	testForward(t, display, browser, frame, frame)
	cancel()
	testStopped(t, done)
}
func TestRelayViewRejectsInputAndClipboard(t *testing.T) {
	for name, payload := range map[string][]byte{"key": {4, 1, 0, 0, 0, 0, 0, 65}, "pointer": {5, 1, 0, 1, 0, 1}, "clipboard": {6, 0, 0, 0, 0, 0, 0, 1, 'x'}} {
		t.Run(name, func(t *testing.T) {
			browser, display, _, done := testRelay(t, ModeView)
			go testWrite(browser, payload)
			testStopped(t, done)
			display.SetReadDeadline(time.Now().Add(time.Second))
			b := make([]byte, 1)
			if n, _ := display.Read(b); n != 0 {
				t.Fatal("viewer input reached display")
			}
		})
	}
}
func TestRelayControlInputAndClipboardBoundary(t *testing.T) {
	browser, display, _, done := testRelay(t, ModeControl)
	for _, payload := range [][]byte{{4, 1, 0, 0, 0, 0, 0, 65}, {5, 1, 0, 1, 0, 1}} {
		testForward(t, browser, display, payload, payload)
	}
	go testWrite(browser, []byte{6, 0, 0, 0, 0, 0, 0, 1, 'x'})
	testStopped(t, done)
	display.SetReadDeadline(time.Now().Add(time.Second))
	if n, _ := display.Read(make([]byte, 1)); n != 0 {
		t.Fatal("clipboard reached display")
	}
}
func TestRelayCancelUnblocksReadsAndWrites(t *testing.T) {
	for _, blockedWrite := range []bool{false, true} {
		t.Run(map[bool]string{false: "read", true: "write"}[blockedWrite], func(t *testing.T) {
			browser, _, cancel, done := testRelay(t, ModeControl)
			if blockedWrite {
				written := make(chan error, 1)
				go func() { written <- testWrite(browser, []byte{4, 1, 0, 0, 0, 0, 0, 65}) }()
				select {
				case <-written:
				case <-time.After(time.Second):
					t.Fatal("relay failed to read input")
				}
			}
			cancel()
			testStopped(t, done)
		})
	}
}

func TestRelayFragmentedControlAndMalformedMessages(t *testing.T) {
	t.Run("fragmented", func(t *testing.T) {
		browser, display, cancel, done := testRelay(t, ModeControl)
		payload := []byte{4, 1, 0, 0, 0, 0, 0, 65}
		written := make(chan error, 1)
		go func() {
			for _, b := range payload {
				if e := testWrite(browser, []byte{b}); e != nil {
					written <- e
					return
				}
			}
			written <- nil
		}()
		display.SetReadDeadline(time.Now().Add(time.Second))
		got, e := testRead(display, len(payload))
		if e != nil || string(got) != string(payload) {
			t.Fatal("fragmented input", got, e)
		}
		if e = <-written; e != nil {
			t.Fatal(e)
		}
		cancel()
		testStopped(t, done)
	})
	for name, payload := range map[string][]byte{
		"too-many-encodings":    {2, 0, 0, 65},
		"out-of-bounds-update":  {3, 0, 5, 0, 0, 0, 0, 1, 0, 1},
		"out-of-bounds-pointer": {5, 0, 5, 0, 0, 0},
		"invalid-key-padding":   {4, 1, 1, 0, 0, 0, 0, 65},
		"extension":             {150},
	} {
		t.Run(name, func(t *testing.T) {
			browser, display, _, done := testRelay(t, ModeControl)
			go testWrite(browser, payload)
			select {
			case e := <-done:
				if e == nil {
					t.Fatal("invalid input accepted")
				}
			case <-time.After(time.Second):
				t.Fatal("invalid input did not close")
			}
			display.SetReadDeadline(time.Now().Add(time.Second))
			if n, _ := display.Read(make([]byte, 1)); n != 0 {
				t.Fatal("invalid message forwarded")
			}
		})
	}
}

func TestRelayCancelUnblocksBrowserWrite(t *testing.T) {
	_, display, cancel, done := testRelay(t, ModeView)
	// The browser deliberately stops reading. The complete framebuffer header
	// enters the relay; forwarding it cannot finish on an unread net.Pipe.
	entered := make(chan error, 1)
	go func() { entered <- testWrite(display, []byte{0, 0, 0, 1}) }()
	select {
	case e := <-entered:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("server header not consumed")
	}
	cancel()
	testStopped(t, done)
}

func TestRelayInvalidArgumentsCloseOwnedTransport(t *testing.T) {
	for _, missing := range []string{"client", "server", "context"} {
		t.Run(missing, func(t *testing.T) {
			a, b := net.Pipe()
			defer b.Close()
			var err error
			switch missing {
			case "client":
				err = Relay(context.Background(), nil, a, ModeView)
			case "server":
				err = Relay(context.Background(), a, nil, ModeView)
			case "context":
				other, peer := net.Pipe()
				defer peer.Close()
				err = Relay(nil, a, other, ModeView)
			}
			if !errors.Is(err, ErrProtocol) {
				t.Fatal(err)
			}
			_ = b.SetReadDeadline(time.Now().Add(time.Second))
			var one [1]byte
			if _, e := b.Read(one[:]); !errors.Is(e, io.EOF) {
				t.Fatalf("owned transport leaked: %v", e)
			}
		})
	}
}
