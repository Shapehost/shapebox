package androiddisplay

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"time"

	"github.com/shapehost/shapebox/internal/guestdesktop"
)

var banner = []byte("RFB 003.008\n")
var bgr = []byte{32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0}
var rgb = []byte{32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 0, 8, 16, 0, 0, 0}

func write(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, e := w.Write(b)
		if e != nil {
			return e
		}
		if n <= 0 || n > len(b) {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}
func expect(r io.Reader, want []byte) error {
	got := make([]byte, len(want))
	if _, e := io.ReadFull(r, got); e != nil {
		return e
	}
	if !bytes.Equal(got, want) {
		return ErrInvalid
	}
	return nil
}

// Serve owns one attachment. Input is emitted only on a complete typed gesture;
// canceled or partially received gestures are discarded, never replayed.
func Serve(ctx context.Context, conn net.Conn, mode guestdesktop.Mode, backend Backend) error {
	return ServePolicy(ctx, conn, mode, backend, guestdesktop.AndroidPolicy())
}
func ServePolicy(ctx context.Context, conn net.Conn, mode guestdesktop.Mode, backend Backend, policy guestdesktop.Policy) error {
	if !policy.IsAndroid() {
		conn.Close()
		return ErrInvalid
	}
	width, height := int(policy.Width), int(policy.Height)
	defer conn.Close()
	if backend == nil || (mode != guestdesktop.ModeView && mode != guestdesktop.ModeControl) {
		return ErrInvalid
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if e := conn.SetDeadline(time.Now().Add(10 * time.Second)); e != nil {
		return e
	}
	for _, step := range []struct{ send, receive []byte }{{banner, banner}, {[]byte{1, 1}, []byte{1}}, {[]byte{0, 0, 0, 0}, []byte{1}}} {
		if e := write(conn, step.send); e != nil {
			return e
		}
		if e := expect(conn, step.receive); e != nil {
			return e
		}
	}
	name := []byte("Managed Android")
	header := make([]byte, 24+len(name))
	binary.BigEndian.PutUint16(header, uint16(width))
	binary.BigEndian.PutUint16(header[2:], uint16(height))
	copy(header[4:], bgr)
	binary.BigEndian.PutUint32(header[20:], uint32(len(name)))
	copy(header[24:], name)
	if e := write(conn, header); e != nil {
		return e
	}
	conn.SetDeadline(time.Time{})
	redFirst := false
	var lastFrame time.Time
	var gesture *Input
	var pressed time.Time
	var lastInput time.Time
	window := time.Now()
	messages := 0
	applyInput := func(q Input) error {
		if delay := time.Until(lastInput.Add(100 * time.Millisecond)); delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
		lastInput = time.Now()
		return applyFor(ctx, backend, q, width, height)
	}
	for {
		var msg [20]byte
		if _, e := io.ReadFull(conn, msg[:1]); e != nil {
			return e
		}
		if time.Since(window) >= time.Second {
			window = time.Now()
			messages = 0
		}
		messages++
		if messages > 256 {
			return ErrInvalid
		}
		size := 0
		switch msg[0] {
		case 0:
			size = 20
		case 2:
			size = 4
		case 3:
			size = 10
		case 4:
			size = 8
		case 5:
			size = 6
		default:
			return ErrInvalid
		}
		if _, e := io.ReadFull(conn, msg[1:size]); e != nil {
			return e
		}
		switch msg[0] {
		case 0:
			if !bytes.Equal(msg[1:4], []byte{0, 0, 0}) || (!bytes.Equal(msg[4:20], rgb) && !bytes.Equal(msg[4:20], bgr)) {
				return ErrInvalid
			}
			redFirst = bytes.Equal(msg[4:20], rgb)
		case 2:
			n := binary.BigEndian.Uint16(msg[2:4])
			if msg[1] != 0 || n > 64 {
				return ErrInvalid
			}
			var enc [256]byte
			if _, e := io.ReadFull(conn, enc[:int(n)*4]); e != nil {
				return e
			}
			for i := 0; i < int(n); i++ {
				if binary.BigEndian.Uint32(enc[i*4:]) != 0 {
					return ErrInvalid
				}
			}
		case 3:
			x, y, w, h := int(binary.BigEndian.Uint16(msg[2:])), int(binary.BigEndian.Uint16(msg[4:])), int(binary.BigEndian.Uint16(msg[6:])), int(binary.BigEndian.Uint16(msg[8:]))
			if msg[1] > 1 || w < 1 || h < 1 || x+w > width || y+h > height {
				return ErrInvalid
			}
			// Emit a complete native frame so screenshot export never combines partial updates.
			x, y, w, h = 0, 0, width, height
			if delay := time.Until(lastFrame.Add(FrameInterval)); delay > 0 {
				timer := time.NewTimer(delay)
				select {
				case <-ctx.Done():
					timer.Stop()
					return ctx.Err()
				case <-timer.C:
				}
			}
			capture, cancel := context.WithTimeout(ctx, 10*time.Second)
			raw, e := backend.Capture(capture)
			cancel()
			if e != nil {
				return e
			}
			image, e := DecodeFor(raw, width, height)
			if e != nil {
				return e
			}
			lastFrame = time.Now()
			rect := make([]byte, 16)
			binary.BigEndian.PutUint16(rect[2:], 1)
			binary.BigEndian.PutUint16(rect[4:], uint16(x))
			binary.BigEndian.PutUint16(rect[6:], uint16(y))
			binary.BigEndian.PutUint16(rect[8:], uint16(w))
			binary.BigEndian.PutUint16(rect[10:], uint16(h))
			if e = write(conn, rect); e != nil {
				return e
			}
			row := make([]byte, w*4)
			for py := y; py < y+h; py++ {
				for px := x; px < x+w; px++ {
					r, g, b, _ := image.At(px, py).RGBA()
					i := (px - x) * 4
					if redFirst {
						row[i] = byte(r >> 8)
						row[i+2] = byte(b >> 8)
					} else {
						row[i] = byte(b >> 8)
						row[i+2] = byte(r >> 8)
					}
					row[i+1] = byte(g >> 8)
					row[i+3] = 0
				}
				if e = write(conn, row); e != nil {
					return e
				}
			}
		case 4:
			if mode != guestdesktop.ModeControl || msg[1] > 1 || msg[2] != 0 || msg[3] != 0 {
				return ErrInvalid
			}
			if msg[1] == 0 {
				continue
			}
			codes := map[uint32]int{0xff08: 67, 0xff0d: 66, 0xff1b: 4, 0xff50: 3, 0xff51: 21, 0xff52: 19, 0xff53: 22, 0xff54: 20}
			code, ok := codes[binary.BigEndian.Uint32(msg[4:8])]
			if !ok {
				continue
			}
			if e := applyInput(Input{Action: "key", KeyCode: code}); e != nil {
				return e
			}
		case 5:
			if mode != guestdesktop.ModeControl || msg[1] > 1 {
				return ErrInvalid
			}
			x, y := int(binary.BigEndian.Uint16(msg[2:])), int(binary.BigEndian.Uint16(msg[4:]))
			if x >= width || y >= height {
				return ErrInvalid
			}
			if msg[1] == 1 {
				if gesture == nil {
					gesture = &Input{Action: "tap", X: x, Y: y}
					pressed = time.Now()
				}
				continue
			}
			if gesture == nil {
				continue
			}
			q := *gesture
			gesture = nil
			elapsed := time.Since(pressed)
			if elapsed > 5*time.Second {
				continue
			}
			if abs(x-q.X)+abs(y-q.Y) > 8 {
				q.Action = "swipe"
				q.EndX = x
				q.EndY = y
				q.DurationMS = min(1000, max(1, int(elapsed.Milliseconds())))
			}
			if e := applyInput(q); e != nil {
				return e
			}
		}
	}
}
func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}
func apply(ctx context.Context, b Backend, q Input) error { return applyFor(ctx, b, q, Width, Height) }
func applyFor(ctx context.Context, b Backend, q Input, width, height int) error {
	if !q.ValidFor(width, height) {
		return ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return b.Input(ctx, q)
}
