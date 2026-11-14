package desktoprfb

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

func TestClientRefusesMalformedBeforeForwarding(t *testing.T) {
	for _, msg := range [][]byte{
		{3, 2, 0, 0, 0, 0, 0, 1, 0, 1},
		{3, 0, 255, 255, 0, 0, 0, 2, 0, 1},
		{3, 0, 0, 0, 0, 0, 0, 0, 0, 1},
		{2, 0, 0, 65}, {2, 1, 0, 0},
		{4, 2, 0, 0, 0, 0, 0, 65}, {4, 1, 1, 0, 0, 0, 0, 65},
		{5, 128, 0, 0, 0, 0}, {5, 0, 5, 0, 0, 0},
		{6}, {150}, {248}, {251}, {255},
		append([]byte{0, 1, 0, 0}, clientPixelFormat...),
		append([]byte{0, 0, 0, 0}, pixelFormat...),
	} {
		var out bytes.Buffer
		if err := copyClient(&out, bytes.NewReader(msg), ModeControl, 1280, 800); !errors.Is(err, ErrProtocol) {
			t.Fatalf("message %v: %v", msg, err)
		}
		if out.Len() != 0 {
			t.Fatalf("invalid message forwarded: %v", msg)
		}
	}
}
func TestClientTruncatedEncodingListNeverForwarded(t *testing.T) {
	var out bytes.Buffer
	if err := copyClient(&out, bytes.NewReader([]byte{2, 0, 0, 1, 0}), ModeView, 1280, 800); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(err)
	}
	if out.Len() != 0 {
		t.Fatal("partial negotiation forwarded")
	}
}
func FuzzClientParserBounded(f *testing.F) {
	f.Add([]byte{3, 1, 0, 0, 0, 0, 0, 1, 0, 1})
	f.Add([]byte{2, 0, 0, 1, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 4096 {
			t.Skip()
		}
		var out bytes.Buffer
		_ = copyClient(&out, bytes.NewReader(b), ModeView, 1280, 800)
		// Output must itself be valid viewer grammar and idempotently normalized.
		var again bytes.Buffer
		err := copyClient(&again, bytes.NewReader(out.Bytes()), ModeView, 1280, 800)
		if !errors.Is(err, io.EOF) || !bytes.Equal(out.Bytes(), again.Bytes()) {
			t.Fatalf("invalid emitted viewer stream: %v", err)
		}
		if out.Len() > len(b)*2+8 {
			t.Fatal("unbounded normalization")
		}
	})
}
func TestServerHandshakeRejectsUntrustedGeometry(t *testing.T) {
	// Feed all legitimate peer messages through split readers/writers to avoid
	// depending on scheduling while proving rejected ServerInit is not forwarded.
	for _, kind := range []string{"width", "height", "name", "format", "version", "security", "result"} {
		server := append([]byte{}, version...)
		server = append(server, 1, 1, 0, 0, 0, 0)
		header := make([]byte, 24)
		binary.BigEndian.PutUint16(header[:2], 1280)
		binary.BigEndian.PutUint16(header[2:4], 800)
		copy(header[4:20], pixelFormat)
		switch kind {
		case "width":
			binary.BigEndian.PutUint16(header[:2], 1281)
		case "height":
			binary.BigEndian.PutUint16(header[2:4], 801)
		case "name":
			binary.BigEndian.PutUint32(header[20:], 129)
		case "format":
			header[4] = 8
		case "version":
			server[10] = '7'
		case "security":
			server[13] = 2
		case "result":
			server[17] = 1
		}
		server = append(server, header...)
		var clientOut, serverOut bytes.Buffer
		clientIn := append(append([]byte{}, version...), 1, 1)
		_, _, err := handshake(splitRW{bytes.NewReader(clientIn), &clientOut}, splitRW{bytes.NewReader(server), &serverOut})
		if !errors.Is(err, ErrProtocol) {
			t.Fatalf("%s: %v", kind, err)
		}
		if clientOut.Len() > 18 {
			t.Fatalf("%s: invalid ServerInit forwarded", kind)
		}
	}
}

type splitRW struct {
	io.Reader
	io.Writer
}
