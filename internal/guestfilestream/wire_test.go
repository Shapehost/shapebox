package guestfilestream

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
)

func wireDescriptor(b []byte) Descriptor {
	h := sha256.Sum256(b)
	return Descriptor{Version: Version, TransferID: strings.Repeat("a", 32), CommandSHA256: strings.Repeat("b", 64), Size: int64(len(b)), ContentSHA256: hex.EncodeToString(h[:])}
}
func TestWirePayloadBoundsIntegrityAndTermination(t *testing.T) {
	for _, size := range []int{0, 1, MaxChunkBytes, MaxChunkBytes + 1, 2 << 20} {
		data := bytes.Repeat([]byte{0x82}, size)
		d := wireDescriptor(data)
		var wire, output bytes.Buffer
		if err := SendPayload(&wire, bytes.NewReader(data), d); err != nil {
			t.Fatal(err)
		}
		original := append([]byte(nil), wire.Bytes()...)
		if err := ReceivePayload(&output, &wire, d); err != nil || !bytes.Equal(output.Bytes(), data) {
			t.Fatalf("size %d: %v", size, err)
		}
		if err := ReceivePayload(io.Discard, bytes.NewReader(original[:len(original)-1]), d); err == nil {
			t.Fatal("accepted truncated terminal")
		}
		if size > 0 {
			original[12] ^= 1
			if err := ReceivePayload(io.Discard, bytes.NewReader(original), d); err == nil {
				t.Fatal("accepted corrupt data")
			}
		}
	}
}
func TestWireRejectsSourceLengthAndHash(t *testing.T) {
	d := wireDescriptor([]byte("test"))
	for _, data := range []string{"tes", "testx", "fail"} {
		if err := SendPayload(io.Discard, strings.NewReader(data), d); err == nil {
			t.Fatalf("accepted %q", data)
		}
	}
}
func TestWireRejectsHeaderBeforeReadingBody(t *testing.T) {
	d := wireDescriptor([]byte("test"))
	for _, pair := range [][2]uint64{{1, 1}, {0, MaxChunkBytes + 1}, {0, 5}, {0, 0}, {^uint64(0), 1}} {
		var h [12]byte
		binary.BigEndian.PutUint64(h[:8], pair[0])
		binary.BigEndian.PutUint32(h[8:], uint32(pair[1]))
		if err := ReceivePayload(io.Discard, bytes.NewReader(h[:]), d); !errors.Is(err, ErrInvalid) {
			t.Fatalf("header %v: %v", pair, err)
		}
	}
}

type shortWriter struct{ bytes.Buffer }

func (w *shortWriter) Write(b []byte) (int, error) {
	if len(b) > 3 {
		b = b[:3]
	}
	return w.Buffer.Write(b)
}

type stalledWriter struct{}

func (stalledWriter) Write([]byte) (int, error) { return 0, nil }
func TestWireShortWritesAndMetadataStrictness(t *testing.T) {
	var w shortWriter
	want := struct {
		Value int `json:"value"`
	}{42}
	if err := WriteMetadata(&w, want); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Value int `json:"value"`
	}
	if err := ReadMetadata(&w, &got); err != nil || got != want {
		t.Fatalf("%+v %v", got, err)
	}
	if err := WriteMetadata(stalledWriter{}, want); !errors.Is(err, io.ErrShortWrite) {
		t.Fatal(err)
	}
	for _, raw := range []string{`{"unknown":1}`, `{"value":1} {}`, `null {}`, `null`, `[]`, `{"value":"wrong"}`} {
		var wire bytes.Buffer
		var h [4]byte
		binary.BigEndian.PutUint32(h[:], uint32(len(raw)))
		wire.Write(h[:])
		wire.WriteString(raw)
		if ReadMetadata(&wire, &got) == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	for _, n := range []uint32{0, MaxMetadataBytes + 1, ^uint32(0)} {
		var h [4]byte
		binary.BigEndian.PutUint32(h[:], n)
		if !errors.Is(ReadMetadata(bytes.NewReader(h[:]), &got), ErrInvalid) {
			t.Fatal(n)
		}
	}
	data := bytes.Repeat([]byte("a"), MaxChunkBytes+7)
	w.Reset()
	if err := SendPayload(&w, bytes.NewReader(data), wireDescriptor(data)); err != nil {
		t.Fatal(err)
	}
	if err := ReceivePayload(io.Discard, &w, wireDescriptor(data)); err != nil {
		t.Fatal(err)
	}
}

type zeroSource struct{}

func (zeroSource) Read(b []byte) (int, error) { clear(b); return len(b), nil }

type chunkSink struct {
	total   int64
	largest int
}

func (s *chunkSink) Write(b []byte) (int, error) {
	s.total += int64(len(b))
	s.largest = max(s.largest, len(b))
	return len(b), nil
}
func TestWireFullFileLimitWithBoundedChunks(t *testing.T) {
	h := sha256.New()
	if _, err := io.CopyBuffer(h, io.LimitReader(zeroSource{}, MaxFileBytes), make([]byte, MaxChunkBytes)); err != nil {
		t.Fatal(err)
	}
	d := wireDescriptor(nil)
	d.Size = MaxFileBytes
	d.ContentSHA256 = hex.EncodeToString(h.Sum(nil))
	reader, writer := io.Pipe()
	defer reader.Close()
	done := make(chan error, 1)
	go func() {
		err := SendPayload(writer, io.LimitReader(zeroSource{}, MaxFileBytes), d)
		writer.CloseWithError(err)
		done <- err
	}()
	var sink chunkSink
	receiveErr := ReceivePayload(&sink, reader, d)
	reader.CloseWithError(receiveErr)
	sendErr := <-done
	if receiveErr != nil || sendErr != nil || sink.total != MaxFileBytes || sink.largest > MaxChunkBytes {
		t.Fatalf("receive=%v send=%v sink=%+v", receiveErr, sendErr, sink)
	}
}

func TestWireTerminalPreservesReceiptAndRejectsDuplicateChunk(t *testing.T) {
	data := bytes.Repeat([]byte("x"), MaxChunkBytes+1)
	d := wireDescriptor(data)
	var wire bytes.Buffer
	if err := SendPayload(&wire, bytes.NewReader(data), d); err != nil {
		t.Fatal(err)
	}
	original := append([]byte(nil), wire.Bytes()...)
	receipt := struct {
		Status string `json:"status"`
	}{"staged"}
	if err := WriteMetadata(&wire, receipt); err != nil {
		t.Fatal(err)
	}
	if err := ReceivePayload(io.Discard, &wire, d); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Status string `json:"status"`
	}
	if err := ReadMetadata(&wire, &got); err != nil || got != receipt {
		t.Fatalf("receipt consumed: %+v %v", got, err)
	}
	binary.BigEndian.PutUint64(original[12+MaxChunkBytes:20+MaxChunkBytes], 0)
	if err := ReceivePayload(io.Discard, bytes.NewReader(original), d); !errors.Is(err, ErrInvalid) {
		t.Fatalf("duplicate offset: %v", err)
	}
}

func TestReadMetadataReplacesOptionalFieldsAtomically(t *testing.T) {
	type message struct {
		Value    int    `json:"value"`
		Optional string `json:"optional,omitempty"`
	}
	old := message{Value: 1, Optional: "previous-authority"}
	var wire bytes.Buffer
	if err := WriteMetadata(&wire, message{Value: 2}); err != nil {
		t.Fatal(err)
	}
	if err := ReadMetadata(&wire, &old); err != nil || old.Value != 2 || old.Optional != "" {
		t.Fatalf("stale field: %+v %v", old, err)
	}
	if err := WriteMetadata(&wire, map[string]any{"value": 3, "unknown": true}); err != nil {
		t.Fatal(err)
	}
	if err := ReadMetadata(&wire, &old); err == nil || old.Value != 2 {
		t.Fatalf("invalid frame mutated output: %+v %v", old, err)
	}
}

func TestWireMissingTerminalIsNotCleanEOF(t *testing.T) {
	data := []byte("complete bytes are not complete protocol")
	d := wireDescriptor(data)
	var wire bytes.Buffer
	if err := SendPayload(&wire, bytes.NewReader(data), d); err != nil {
		t.Fatal(err)
	}
	raw := wire.Bytes()
	if err := ReceivePayload(io.Discard, bytes.NewReader(raw[:len(raw)-12]), d); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("missing terminal: %v", err)
	}
}

func TestWireTruncatedBodyNeverSignalsCleanEOF(t *testing.T) {
	var header [12]byte
	binary.BigEndian.PutUint32(header[8:], 3)
	for _, partial := range []string{"", "x", "xy"} {
		raw := append(header[:], partial...)
		err := ReceivePayload(io.Discard, bytes.NewReader(raw), wireDescriptor([]byte("xyz")))
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("chunk with %d bytes: %v", len(partial), err)
		}
	}
}

func TestAmbiguousMetadataPreservesDestinationAndNextFrame(t *testing.T) {
	for _, body := range []string{
		`{"state":"uncertain","state":"released"}`,
		`{"State":"released"}`,
		`{"receipt":{"state":"committed","st\u0061te":"released"}}`,
		`{"state":"` + string([]byte{0xff}) + `"}`,
	} {
		src := bytes.NewBuffer(metadataFrame([]byte(body)))
		if err := WriteMetadata(src, map[string]string{"state": "absent"}); err != nil {
			t.Fatal(err)
		}
		previous := &Receipt{State: "committed"}
		output := Status{State: "original", Receipt: previous}
		if err := ReadMetadata(src, &output); !errors.Is(err, ErrInvalid) || output.State != "original" || output.Receipt != previous {
			t.Errorf("ambiguous metadata changed destination: %s (%v)", body, err)
		}
		if err := ReadMetadata(src, &output); err != nil || output.State != "absent" || output.Receipt != nil {
			t.Fatalf("next frame lost: %v", err)
		}
	}
}

// A reader can report an interruption together with bytes that exactly
// fill a chunk, then return EOF on the next call.
type boundarySource struct {
	data []byte
	stop int
	err  error
}

func (s *boundarySource) Read(p []byte) (int, error) {
	if len(s.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, s.data)
	s.data = s.data[n:]
	s.stop -= n
	if s.stop == 0 {
		return n, s.err
	}
	return n, nil
}

func TestSendPayloadInterruptedReadAtChunkBoundary(t *testing.T) {
	data := bytes.Repeat([]byte{0x42}, MaxChunkBytes+37)
	d := wireDescriptor(data)
	for _, tc := range []struct {
		name       string
		at, staged int
		err, want  error
	}{
		{"first chunk", MaxChunkBytes, 0, io.ErrClosedPipe, io.ErrClosedPipe},
		{"last chunk", len(data), MaxChunkBytes, io.ErrClosedPipe, io.ErrClosedPipe},
		{"early EOF", MaxChunkBytes, 0, io.EOF, io.ErrUnexpectedEOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var wire, staged bytes.Buffer
			source := &boundarySource{data: data, stop: tc.at, err: tc.err}
			if err := SendPayload(&wire, source, d); !errors.Is(err, tc.want) {
				t.Fatalf("source interruption returned %v", err)
			}
			if err := ReceivePayload(&staged, &wire, d); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("interrupted payload returned %v", err)
			}
			if !bytes.Equal(staged.Bytes(), data[:tc.staged]) {
				t.Fatal("staged bytes differ")
			}
		})
	}
	var wire, got bytes.Buffer
	source := &boundarySource{data: data, stop: len(data), err: io.EOF}
	if err := SendPayload(&wire, source, d); err != nil {
		t.Fatal(err)
	}
	if err := ReceivePayload(&got, &wire, d); err != nil || !bytes.Equal(got.Bytes(), data) {
		t.Fatalf("clean retry: %v", err)
	}
}

type idleSource int

func (s *idleSource) Read([]byte) (int, error) {
	(*s)++
	if *s > 1000 {
		return 0, io.ErrClosedPipe
	}
	return 0, nil
}

func TestSendPayloadStopsWhenSourceMakesNoProgress(t *testing.T) {
	for _, data := range [][]byte{nil, []byte("x")} {
		var source idleSource
		var wire bytes.Buffer
		if err := SendPayload(&wire, &source, wireDescriptor(data)); !errors.Is(err, io.ErrNoProgress) || wire.Len() != 0 {
			t.Fatalf("no progress at size %d: %v after %d calls", len(data), err, source)
		}
	}
}
