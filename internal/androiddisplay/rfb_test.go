package androiddisplay

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"github.com/ccycv/agents-cloud/internal/guestdesktop"
	"image"
	"image/color"
	"image/png"
	"io"
	"net"
	"testing"
	"time"
)

type fakeDisplay struct {
	png    []byte
	inputs chan Input
}

func (b *fakeDisplay) Capture(context.Context) ([]byte, error) { return b.png, nil }
func (b *fakeDisplay) Input(_ context.Context, q Input) error  { b.inputs <- q; return nil }
func fixture(t *testing.T, mode guestdesktop.Mode) (net.Conn, *fakeDisplay, <-chan error) {
	t.Helper()
	im := image.NewRGBA(image.Rect(0, 0, Width, Height))
	im.SetRGBA(0, 0, color.RGBA{R: 10, G: 20, B: 30, A: 255})
	var out bytes.Buffer
	if e := png.Encode(&out, im); e != nil {
		t.Fatal(e)
	}
	b := &fakeDisplay{png: out.Bytes(), inputs: make(chan Input, 2)}
	client, server := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, server, mode, b) }()
	t.Cleanup(func() { cancel(); client.Close() })
	client.SetDeadline(time.Now().Add(5 * time.Second))
	if e := expect(client, banner); e != nil {
		t.Fatal(e)
	}
	write(client, banner)
	if e := expect(client, []byte{1, 1}); e != nil {
		t.Fatal(e)
	}
	write(client, []byte{1})
	if e := expect(client, []byte{0, 0, 0, 0}); e != nil {
		t.Fatal(e)
	}
	write(client, []byte{1})
	var header [24]byte
	if _, e := io.ReadFull(client, header[:]); e != nil {
		t.Fatal(e)
	}
	if binary.BigEndian.Uint16(header[:]) != Width || binary.BigEndian.Uint16(header[2:]) != Height {
		t.Fatal("wrong native geometry")
	}
	if _, e := io.CopyN(io.Discard, client, int64(binary.BigEndian.Uint32(header[20:]))); e != nil {
		t.Fatal(e)
	}
	return client, b, done
}
func TestNativeFrameAndViewerInputRefusal(t *testing.T) {
	client, b, done := fixture(t, guestdesktop.ModeView)
	request := []byte{3, 0, 0, 0, 0, 0, 0, 1, 0, 1}
	if e := write(client, request); e != nil {
		t.Fatal(e)
	}
	frame := make([]byte, 16+Width*Height*4)
	if _, e := io.ReadFull(client, frame); e != nil {
		t.Fatal(e)
	}
	if binary.BigEndian.Uint16(frame[8:]) != Width || binary.BigEndian.Uint16(frame[10:]) != Height || !bytes.Equal(frame[16:20], []byte{30, 20, 10, 0}) {
		t.Fatal("not a complete native BGRX frame")
	}
	write(client, []byte{5, 1, 0, 1, 0, 1})
	if e := <-done; !errors.Is(e, ErrInvalid) {
		t.Fatal(e)
	}
	if len(b.inputs) != 0 {
		t.Fatal("viewer mutated guest")
	}
}
func TestTypedControlAndCanceledGesture(t *testing.T) {
	client, b, done := fixture(t, guestdesktop.ModeControl)
	write(client, []byte{5, 1, 0, 10, 0, 20})
	write(client, []byte{5, 0, 0, 10, 0, 20})
	select {
	case q := <-b.inputs:
		if q.Action != "tap" || q.X != 10 || q.Y != 20 {
			t.Fatal(q)
		}
	case <-time.After(time.Second):
		t.Fatal("no tap")
	}
	write(client, []byte{4, 1, 0, 0, 0, 0, 255, 27})
	select {
	case q := <-b.inputs:
		if q.Action != "key" || q.KeyCode != 4 {
			t.Fatal(q)
		}
	case <-time.After(time.Second):
		t.Fatal("no back key")
	}
	write(client, []byte{5, 1, 0, 1, 0, 1})
	client.Close()
	<-done
	if len(b.inputs) != 0 {
		t.Fatal("partial gesture replayed")
	}
}
func TestInputAndImageBounds(t *testing.T) {
	for _, q := range []Input{{Action: "tap", X: Width}, {Action: "tap", Y: -1}, {Action: "key", KeyCode: 26}, {Action: "swipe", DurationMS: 1001}, {Action: "text"}} {
		if q.Valid() {
			t.Fatal(q)
		}
	}
	var out bytes.Buffer
	png.Encode(&out, image.NewRGBA(image.Rect(0, 0, 1, 1)))
	if _, e := Decode(out.Bytes()); e == nil {
		t.Fatal("foreign dimensions")
	}
	if _, e := Decode(make([]byte, MaxPNG+1)); e == nil {
		t.Fatal("unbounded PNG")
	}
}
