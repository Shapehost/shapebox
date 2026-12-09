// Package desktoprfb enforces the initial desktop RFB contract at a trusted
// gateway. It does not authenticate a user or authorize a machine attachment.
// Callers must bind both transports and mode to current desktop authority and
// cancel the context when authority expires. No public endpoint uses this yet.
package desktoprfb

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"github.com/shapehost/shapebox/internal/guestdesktop"
	"io"
	"net"
	"time"
)

type Mode string

const (
	ModeView    Mode = "view"
	ModeControl Mode = "control"
)

var ErrProtocol = errors.New("desktop RFB protocol refused")
var version = []byte("RFB 003.008\n")

// TigerVNC native ServerInit uses BGRX; noVNC explicitly requests RGBX below.
var pixelFormat = []byte{32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0}
var clientPixelFormat = []byte{32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 0, 8, 16, 0, 0, 0}

// Relay exclusively owns and closes both connections, including on handshake
// failure. Context cancellation closes both sides and joins forwarding workers.
// No buffering grows with framebuffer size or with a stalled receiver.
func Relay(ctx context.Context, client, server net.Conn, mode Mode) error {
	return relay(ctx, client, server, mode, nil)
}

// RelayPolicy requires the ServerInit geometry to match signed attachment policy.
func RelayPolicy(ctx context.Context, client, server net.Conn, mode Mode, policy guestdesktop.Policy) error {
	if policy.Validate() != nil {
		if client != nil {
			client.Close()
		}
		if server != nil {
			server.Close()
		}
		return ErrProtocol
	}
	return relay(ctx, client, server, mode, &policy)
}
func relay(ctx context.Context, client, server net.Conn, mode Mode, policy *guestdesktop.Policy) error {
	if client == nil || server == nil || ctx == nil {
		if client != nil {
			client.Close()
		}
		if server != nil {
			server.Close()
		}
		return ErrProtocol
	}
	defer client.Close()
	defer server.Close()
	if mode != ModeView && mode != ModeControl {
		return ErrProtocol
	}
	done := make(chan struct{})
	watcher := make(chan struct{})
	go func() {
		defer close(watcher)
		select {
		case <-ctx.Done():
			client.Close()
			server.Close()
		case <-done:
		}
	}()
	defer func() { close(done); <-watcher }()
	if err := ctx.Err(); err != nil {
		return err
	}
	deadline := time.Now().Add(10 * time.Second)
	if err := client.SetDeadline(deadline); err != nil {
		return err
	}
	if err := server.SetDeadline(deadline); err != nil {
		return err
	}
	width, height, err := handshakePolicy(client, server, policy)
	if err != nil {
		return err
	}
	if err = client.SetDeadline(time.Time{}); err != nil {
		return err
	}
	if err = server.SetDeadline(time.Time{}); err != nil {
		return err
	}
	results := make(chan error, 2)
	go func() { results <- copyClient(deadlineWriter{server}, client, mode, width, height) }()
	go func() { results <- copyServer(deadlineWriter{client}, server, width, height) }()
	err = <-results
	client.Close()
	server.Close()
	<-results
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

type deadlineWriter struct{ net.Conn }

func (w deadlineWriter) Write(b []byte) (int, error) {
	if err := w.SetWriteDeadline(time.Now().Add(15 * time.Second)); err != nil {
		return 0, err
	}
	return w.Conn.Write(b)
}
func writeFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, e := w.Write(b)
		if n < 0 || n > len(b) {
			return io.ErrShortWrite
		}
		b = b[n:]
		if e != nil {
			return e
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
func transferExact(dst io.Writer, src io.Reader, expected []byte) error {
	b := make([]byte, len(expected))
	if _, e := io.ReadFull(src, b); e != nil {
		return e
	}
	if !bytes.Equal(b, expected) {
		return ErrProtocol
	}
	return writeFull(dst, b)
}
func handshake(client, server io.ReadWriter) (uint16, uint16, error) {
	return handshakePolicy(client, server, nil)
}
func handshakePolicy(client, server io.ReadWriter, policy *guestdesktop.Policy) (uint16, uint16, error) {
	fail := func(e error) (uint16, uint16, error) { return 0, 0, e }
	// Validate each server stage before exposing it to the browser; a malicious
	// guest cannot skip stages or choose a different security/message grammar.
	for _, s := range []struct {
		dst  io.Writer
		src  io.Reader
		want []byte
	}{
		{client, server, version}, {server, client, version},
		{client, server, []byte{1, 1}}, {server, client, []byte{1}},
		{client, server, []byte{0, 0, 0, 0}}, {server, client, []byte{1}},
	} {
		if e := transferExact(s.dst, s.src, s.want); e != nil {
			return fail(e)
		}
	}
	var header [24]byte
	if _, e := io.ReadFull(server, header[:]); e != nil {
		return fail(e)
	}
	width, height := binary.BigEndian.Uint16(header[:2]), binary.BigEndian.Uint16(header[2:4])
	nameBytes := binary.BigEndian.Uint32(header[20:24])
	geometryOK := width > 0 && height > 0 && width <= 1280 && height <= 800
	if policy != nil {
		geometryOK = policy.Validate() == nil && width == policy.Width && height == policy.Height
	}
	if !geometryOK || nameBytes > 128 || !bytes.Equal(header[4:20], pixelFormat) {
		return fail(ErrProtocol)
	}
	name := make([]byte, int(nameBytes))
	if _, e := io.ReadFull(server, name); e != nil {
		return fail(e)
	}
	if e := writeFull(client, header[:]); e != nil {
		return fail(e)
	}
	if e := writeFull(client, name); e != nil {
		return fail(e)
	}
	return width, height, nil
}
