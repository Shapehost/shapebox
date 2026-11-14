package desktoprfb

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"time"
)

func serverUpdate(rectangles ...[]byte) []byte {
	b := []byte{0, 0, 0, 0}
	binary.BigEndian.PutUint16(b[2:], uint16(len(rectangles)))
	for _, r := range rectangles {
		b = append(b, r...)
	}
	return b
}
func serverRectangle(x, y, w, h uint16, encoding uint32, pixels bool) []byte {
	b := make([]byte, 12)
	for i, v := range []uint16{x, y, w, h} {
		binary.BigEndian.PutUint16(b[i*2:], v)
	}
	binary.BigEndian.PutUint32(b[8:], encoding)
	if pixels {
		b = append(b, bytes.Repeat([]byte{0xab}, int(w)*int(h)*4)...)
	}
	return b
}

type fragmentReader struct{ io.Reader }

func (r fragmentReader) Read(b []byte) (int, error) {
	if len(b) > 1 {
		b = b[:1]
	}
	return r.Reader.Read(b)
}

type boundedWriter struct {
	bytes.Buffer
	largest int
}

func (w *boundedWriter) Write(b []byte) (int, error) {
	if len(b) > w.largest {
		w.largest = len(b)
	}
	return w.Buffer.Write(b)
}
func TestServerRawStreamingAndFragmentation(t *testing.T) {
	input := append(serverUpdate(serverRectangle(0, 0, 1280, 800, 0, true)), 2)
	var output boundedWriter
	err := copyServer(&output, fragmentReader{bytes.NewReader(input)}, 1280, 800)
	if !errors.Is(err, io.EOF) || !bytes.Equal(input, output.Bytes()) {
		t.Fatal("raw stream differs", err, output.Len())
	}
	if output.largest > 32<<10 {
		t.Fatal("unbounded write", output.largest)
	}
}
func TestServerRejectsMalformedBeforeRectangleForward(t *testing.T) {
	for name, r := range map[string][]byte{
		"zero-width": serverRectangle(0, 0, 0, 1, 0, false), "zero-height": serverRectangle(0, 0, 1, 0, 0, false),
		"x": serverRectangle(2, 0, 1, 1, 0, false), "y": serverRectangle(0, 2, 1, 1, 0, false),
		"overflow": serverRectangle(65535, 0, 65535, 1, 0, false), "encoding": serverRectangle(0, 0, 1, 1, 1, false),
		"pseudoencoding": serverRectangle(0, 0, 1, 1, 0xffffffff, false),
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			err := copyServer(&out, bytes.NewReader(serverUpdate(r)), 2, 2)
			if !errors.Is(err, ErrProtocol) || out.Len() != 4 {
				t.Fatal("invalid rectangle forwarded", err, out.Len())
			}
		})
	}
	for _, input := range [][]byte{{0, 1, 0, 0}, {0, 0, 1, 1}, {1}, {3}, {150}, {255}} {
		var out bytes.Buffer
		if e := copyServer(&out, bytes.NewReader(input), 2, 2); !errors.Is(e, ErrProtocol) || out.Len() != 0 {
			t.Fatal("invalid header forwarded", e, out.Len())
		}
	}
}
func TestServerCumulativeBudgetCountsOverlap(t *testing.T) {
	first := serverRectangle(0, 0, 2, 2, 0, true)
	second := serverRectangle(0, 0, 1, 1, 0, true)
	var out bytes.Buffer
	e := copyServer(&out, bytes.NewReader(serverUpdate(first, second)), 2, 2)
	if !errors.Is(e, ErrProtocol) || out.Len() != 4+len(first) {
		t.Fatal("overlapping update escaped budget", e, out.Len())
	}
}
func TestServerTruncationAndNegotiatedBounds(t *testing.T) {
	input := serverUpdate(serverRectangle(0, 0, 2, 2, 0, true))
	for n := 0; n < len(input); n++ {
		var out bytes.Buffer
		if e := copyServer(&out, bytes.NewReader(input[:n]), 2, 2); !errors.Is(e, ErrProtocol) {
			t.Fatal("truncated stream accepted", n, e)
		}
	}
	for _, shape := range [][2]uint16{{0, 1}, {1, 0}, {1281, 1}, {1, 801}} {
		var out bytes.Buffer
		if e := copyServer(&out, bytes.NewReader([]byte{2}), shape[0], shape[1]); !errors.Is(e, ErrProtocol) || out.Len() != 0 {
			t.Fatal("invalid negotiated bounds", shape, e)
		}
	}
}
func TestServerCallerCloseUnblocksStalledWrite(t *testing.T) {
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- copyServer(serverSignaledWriter{writer, started}, bytes.NewReader([]byte{2}), 1, 1) }()
	<-started
	// The transport owner closes the blocked destination; parser owns no orphan
	// goroutines and returns the original transport failure.
	failure := errors.New("owner canceled")
	reader.CloseWithError(failure)
	select {
	case err := <-done:
		if !errors.Is(err, failure) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("copy did not join after transport close")
	}
}

type shortServerWriter struct{}

func (shortServerWriter) Write(b []byte) (int, error) { return 0, nil }
func TestServerShortWriteFails(t *testing.T) {
	if e := copyServer(shortServerWriter{}, bytes.NewReader([]byte{2}), 1, 1); !errors.Is(e, io.ErrShortWrite) {
		t.Fatal(e)
	}
}

type serverSignaledWriter struct {
	io.Writer
	started chan struct{}
}

func (w serverSignaledWriter) Write(b []byte) (int, error) {
	close(w.started)
	return w.Writer.Write(b)
}
