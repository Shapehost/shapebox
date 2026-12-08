package streamdriver

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	mathrand "math/rand/v2"
	"slices"
	"time"

	"github.com/shapehost/shapebox/internal/userclient"
	"github.com/coder/websocket"
)

// The gateway's fixed RFB grammar (internal/desktoprfb): version 3.8,
// security None, the TigerVNC BGRX ServerInit format, then the noVNC RGBX
// pixel format and Raw encoding requested by the client.
var (
	rfbVersion        = []byte("RFB 003.008\n")
	serverPixelFormat = []byte{32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0}
	clientPixelFormat = []byte{32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 0, 8, 16, 0, 0, 0}
)

type desktopSession struct {
	conn          *wsStream
	width, height uint16
	pixels        []byte
}

func runDesktop(ctx context.Context, c Client, spec Spec, r *Result) (err error) {
	key, kerr := userclient.NewStreamKey()
	if kerr != nil {
		return kerr
	}
	var raw []byte
	raw, err = c.CreateDesktop(ctx, spec.Project, spec.Machine, key, spec.DesktopMode, "")
	if err != nil {
		return err
	}
	var created struct {
		Desktop struct {
			ID string `json:"id"`
		} `json:"desktop"`
	}
	if json.Unmarshal(raw, &created) != nil || created.Desktop.ID == "" {
		return errProtocol
	}
	id := created.Desktop.ID
	defer func() {
		// Close access so the session holds no attachment after the run.
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if _, rerr := c.RevokeDesktop(cleanup, spec.Project, spec.Machine, id); rerr != nil && err == nil {
			err = errRevoke
		}
	}()
	ws, err := c.OpenDesktopStream(ctx, spec.Project, spec.Machine, id)
	if err != nil {
		return err
	}
	r.Streams++
	defer ws.CloseNow()
	ws.SetReadLimit(1 << 20)
	conn := newStream(ws)
	d := &desktopSession{conn: conn}
	// bounded runs fn with every read and write bounded by one step timeout.
	bounded := func(fn func() error) error {
		defer conn.bound(ctx, spec.StepTimeout)()
		return fn()
	}
	err = bounded(func() error {
		if err := d.handshake(); err != nil {
			return err
		}
		// noVNC's pixel format and encodings, as the relay requires.
		setup := append([]byte{0, 0, 0, 0}, clientPixelFormat...)
		setup = append(setup, 2, 0, 0, 1, 0, 0, 0, 0)
		_, err := conn.Write(setup)
		return err
	})
	if err != nil {
		return err
	}
	deadline := time.Now().Add(spec.Duration)
	for {
		if err = bounded(func() error { return d.step(spec, r) }); err != nil {
			return err
		}
		if !time.Now().Before(deadline) {
			break
		}
		if err = sleep(ctx, spec.Interval); err != nil {
			break
		}
	}
	ws.Close(websocket.StatusNormalClosure, "")
	r.closed(ClientClosed)
	return err
}

func (d *desktopSession) expect(want []byte) error {
	got := make([]byte, len(want))
	if _, err := io.ReadFull(d.conn, got); err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return errProtocol
	}
	return nil
}

func (d *desktopSession) handshake() error {
	if err := d.expect(rfbVersion); err != nil {
		return err
	}
	if _, err := d.conn.Write(rfbVersion); err != nil {
		return err
	}
	if err := d.expect([]byte{1, 1}); err != nil { // one security type: None
		return err
	}
	if _, err := d.conn.Write([]byte{1}); err != nil {
		return err
	}
	if err := d.expect([]byte{0, 0, 0, 0}); err != nil { // SecurityResult OK
		return err
	}
	if _, err := d.conn.Write([]byte{1}); err != nil { // ClientInit, shared
		return err
	}
	var init [24]byte
	if _, err := io.ReadFull(d.conn, init[:]); err != nil {
		return err
	}
	d.width, d.height = binary.BigEndian.Uint16(init[0:2]), binary.BigEndian.Uint16(init[2:4])
	name := binary.BigEndian.Uint32(init[20:24])
	if d.width == 0 || d.height == 0 || name > 128 || !bytes.Equal(init[4:20], serverPixelFormat) {
		return errProtocol
	}
	_, err := io.ReadFull(d.conn, make([]byte, name))
	return err
}

// step requests one non-incremental update of a random region and verifies
// the reply: Raw rectangles inside the framebuffer whose pixel bytes arrive in
// full and which together cover the requested region.
func (d *desktopSession) step(spec Spec, r *Result) error {
	w, h := min(uint16(spec.Region), d.width), min(uint16(spec.Region), d.height)
	x := uint16(mathrand.IntN(int(d.width-w) + 1))
	y := uint16(mathrand.IntN(int(d.height-h) + 1))
	msg := []byte{3, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(msg[2:], x)
	binary.BigEndian.PutUint16(msg[4:], y)
	binary.BigEndian.PutUint16(msg[6:], w)
	binary.BigEndian.PutUint16(msg[8:], h)
	if spec.DesktopMode == "control" {
		// A PointerEvent with no buttons inside the region: input traffic
		// the relay accepts only in control mode.
		msg = append(msg, 5, 0, msg[2], msg[3], msg[4], msg[5])
	}
	start := time.Now()
	if _, err := d.conn.Write(msg); err != nil {
		return err
	}
	var kind [1]byte
	for {
		if _, err := io.ReadFull(d.conn, kind[:]); err != nil {
			return err
		}
		if kind[0] == 2 { // Bell
			continue
		}
		if kind[0] != 0 {
			return errProtocol
		}
		break
	}
	var head [3]byte
	if _, err := io.ReadFull(d.conn, head[:]); err != nil {
		return err
	}
	// An update without rectangles fails the coverage check below.
	count := binary.BigEndian.Uint16(head[1:3])
	if head[0] != 0 {
		r.IntegrityFailures++
		return errIntegrity
	}
	// seen marks the requested region's pixels that some rectangle covered;
	// overlapping rectangles must not count twice.
	seen := make([]bool, int(w)*int(h))
	var bytesRead uint64
	var rect [12]byte
	for i := uint16(0); i < count; i++ {
		if _, err := io.ReadFull(d.conn, rect[:]); err != nil {
			return err
		}
		rx, ry := uint32(binary.BigEndian.Uint16(rect[0:2])), uint32(binary.BigEndian.Uint16(rect[2:4]))
		rw, rh := uint32(binary.BigEndian.Uint16(rect[4:6])), uint32(binary.BigEndian.Uint16(rect[6:8]))
		if rw == 0 || rh == 0 || rx+rw > uint32(d.width) || ry+rh > uint32(d.height) || binary.BigEndian.Uint32(rect[8:12]) != 0 {
			r.IntegrityFailures++
			return errIntegrity
		}
		n := uint64(rw) * uint64(rh) * 4
		if uint64(cap(d.pixels)) < n {
			d.pixels = make([]byte, n)
		}
		if _, err := io.ReadFull(d.conn, d.pixels[:n]); err != nil {
			return err
		}
		bytesRead += n
		for py := max(ry, uint32(y)); py < min(ry+rh, uint32(y)+uint32(h)); py++ {
			for px := max(rx, uint32(x)); px < min(rx+rw, uint32(x)+uint32(w)); px++ {
				seen[(py-uint32(y))*uint32(w)+px-uint32(x)] = true
			}
		}
	}
	if slices.Contains(seen, false) {
		r.IntegrityFailures++
		return errIntegrity
	}
	r.Latency.Observe(time.Since(start).Seconds())
	r.Steps++
	r.Bytes += int64(bytesRead)
	return nil
}
