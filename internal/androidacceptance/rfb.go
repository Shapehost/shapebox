package androidacceptance

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
	"net"
	"sync"
	"time"
)

// rfbVersion, the single "None" security type and pixel formats match the
// gateway contract in internal/desktoprfb: the guest serves BGRX and the
// gateway accepts only the RGBX client format requested here.
var (
	rfbVersion        = []byte("RFB 003.008\n")
	serverPixelFormat = []byte{32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0}
	clientPixelFormat = []byte{32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 0, 8, 16, 0, 0, 0}
)

// maxFrameBytes bounds one decoded native frame (1280x1280x4).
const maxFrameBytes = 1280 * 1280 * 4

// RFBViewer is a minimal raw-encoding RFB 3.8 client for the native Android
// policy. It never sends clipboard, keyboard text or extension messages.
type RFBViewer struct {
	conn          net.Conn
	mu            sync.Mutex
	width, height int
	fb            []byte
	close         func()
	now           func() time.Time
}

// NewRFBViewer performs the handshake and requires the exact expected geometry.
// onClose runs once after the stream closes (for example, desktop revocation).
func NewRFBViewer(conn net.Conn, width, height int, onClose func()) (*RFBViewer, error) {
	v := &RFBViewer{conn: conn, close: onClose, now: time.Now}
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	fail := func(e error) (*RFBViewer, error) { v.Close(); return nil, e }
	expect := func(want []byte) error {
		b := make([]byte, len(want))
		if _, e := io.ReadFull(conn, b); e != nil {
			return e
		}
		if !bytes.Equal(b, want) {
			return errors.New("unexpected RFB handshake")
		}
		return nil
	}
	if e := expect(rfbVersion); e != nil {
		return fail(e)
	}
	if _, e := conn.Write(rfbVersion); e != nil {
		return fail(e)
	}
	if e := expect([]byte{1, 1}); e != nil {
		return fail(e)
	}
	if _, e := conn.Write([]byte{1}); e != nil {
		return fail(e)
	}
	if e := expect([]byte{0, 0, 0, 0}); e != nil {
		return fail(e)
	}
	if _, e := conn.Write([]byte{1}); e != nil {
		return fail(e)
	}
	var header [24]byte
	if _, e := io.ReadFull(conn, header[:]); e != nil {
		return fail(e)
	}
	w, h := int(binary.BigEndian.Uint16(header[:2])), int(binary.BigEndian.Uint16(header[2:4]))
	nameLength := binary.BigEndian.Uint32(header[20:24])
	if w == 0 || h == 0 || w > 1280 || h > 1280 || w != width || h != height || !bytes.Equal(header[4:20], serverPixelFormat) || nameLength > 128 {
		return fail(errors.New("RFB geometry or pixel format differs from the signed Android policy"))
	}
	if _, e := io.CopyN(io.Discard, conn, int64(nameLength)); e != nil {
		return fail(e)
	}
	set := append([]byte{0, 0, 0, 0}, clientPixelFormat...)
	if _, e := conn.Write(append(set, 2, 0, 0, 1, 0, 0, 0, 0)); e != nil {
		return fail(e)
	}
	conn.SetDeadline(time.Time{})
	v.width, v.height, v.fb = w, h, make([]byte, w*h*4)
	return v, nil
}

// Frame requests and reads one complete, non-incremental framebuffer update.
// An ended context refuses the request before anything is written.
func (v *RFBViewer) Frame(ctx context.Context) (*Frame, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	deadline := time.Now().Add(15 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	v.conn.SetDeadline(deadline)
	defer v.conn.SetDeadline(time.Time{})
	req := []byte{3, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(req[6:8], uint16(v.width))
	binary.BigEndian.PutUint16(req[8:10], uint16(v.height))
	if _, e := v.conn.Write(req); e != nil {
		return nil, e
	}
	// A non-incremental request needs every pixel anew. Count overlapping
	// rectangles only once, including across separate update messages.
	seen := make([]uint64, (v.width*v.height+63)/64)
	covered := 0
	for {
		var kind [1]byte
		if _, e := io.ReadFull(v.conn, kind[:]); e != nil {
			return nil, e
		}
		switch kind[0] {
		case 2: // Bell carries no payload.
			continue
		case 0:
		default:
			return nil, errors.New("unexpected RFB server message")
		}
		var head [3]byte
		if _, e := io.ReadFull(v.conn, head[:]); e != nil {
			return nil, e
		}
		rects := int(binary.BigEndian.Uint16(head[1:3]))
		if rects == 0 || rects > 64 {
			return nil, errors.New("invalid RFB rectangle count")
		}
		for i := 0; i < rects; i++ {
			var r [12]byte
			if _, e := io.ReadFull(v.conn, r[:]); e != nil {
				return nil, e
			}
			x, y := int(binary.BigEndian.Uint16(r[0:2])), int(binary.BigEndian.Uint16(r[2:4]))
			w, h := int(binary.BigEndian.Uint16(r[4:6])), int(binary.BigEndian.Uint16(r[6:8]))
			if binary.BigEndian.Uint32(r[8:12]) != 0 || w == 0 || h == 0 || x+w > v.width || y+h > v.height || w*h*4 > maxFrameBytes {
				return nil, errors.New("invalid RFB rectangle")
			}
			row := make([]byte, w*4)
			for line := 0; line < h; line++ {
				if _, e := io.ReadFull(v.conn, row); e != nil {
					return nil, e
				}
				start := (y+line)*v.width + x
				copy(v.fb[start*4:], row)
				for pos := start; pos < start+w; {
					word, offset := pos/64, pos%64
					n := min(64-offset, start+w-pos)
					mask := (^uint64(0) >> (64 - n)) << offset
					covered += bits.OnesCount64(mask &^ seen[word])
					seen[word] |= mask
					pos += n
				}
			}
		}
		if covered == v.width*v.height {
			return &Frame{Width: v.width, Height: v.height, Pix: append([]byte(nil), v.fb...), ReceivedAt: v.now()}, nil
		}
	}
}

func (v *RFBViewer) pointer(mask byte, x, y int) error {
	if x < 0 || y < 0 || x >= v.width || y >= v.height {
		return errors.New("pointer outside native display")
	}
	m := []byte{5, mask, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(m[2:4], uint16(x))
	binary.BigEndian.PutUint16(m[4:6], uint16(y))
	v.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, e := v.conn.Write(m)
	return e
}

func pause(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Tap presses and releases at one point, paced under the ten-actions-per-second gate.
// An ended context refuses the tap before the press is sent.
func (v *RFBViewer) Tap(ctx context.Context, x, y int) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if e := v.pointer(1, x, y); e != nil {
		return e
	}
	if e := pause(ctx, 150*time.Millisecond); e != nil {
		return e
	}
	return v.pointer(0, x, y)
}

// Swipe drags in six paced steps, finishing well inside the one-second gesture bound.
// An ended context refuses the swipe before the press is sent.
func (v *RFBViewer) Swipe(ctx context.Context, x1, y1, x2, y2 int) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if e := v.pointer(1, x1, y1); e != nil {
		return e
	}
	for i := 1; i <= 6; i++ {
		if e := pause(ctx, 110*time.Millisecond); e != nil {
			return e
		}
		if e := v.pointer(1, x1+(x2-x1)*i/6, y1+(y2-y1)*i/6); e != nil {
			return e
		}
	}
	return v.pointer(0, x2, y2)
}

// Close closes the stream and then runs the session cleanup once.
func (v *RFBViewer) Close() error {
	e := v.conn.Close()
	if v.close != nil {
		v.close()
		v.close = nil
	}
	return e
}
