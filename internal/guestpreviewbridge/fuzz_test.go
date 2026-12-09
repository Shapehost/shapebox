package guestpreviewbridge

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"runtime"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/guestpreview"
)

type fuzzCountingReader struct {
	r io.Reader
	n int
}

func (c *fuzzCountingReader) Read(p []byte) (int, error) {
	n, e := c.r.Read(p)
	c.n += n
	return n, e
}

func bridgeFrame(body []byte) []byte {
	var h [4]byte
	binary.BigEndian.PutUint32(h[:], uint32(len(body)))
	return append(h[:], body...)
}

// FuzzReadFrame feeds guest-controlled response frames to the host's
// guestpreview bridge reader (hostruntime preview.go). The guest is untrusted: a
// declared length above MaxEnvelopeBytes is refused after the header with no
// allocation or read; an accepted frame consumes exactly its declared bytes,
// round-trips, and is refused with an extra unknown member or a trailing value.
func FuzzReadFrame(f *testing.F) {
	for _, v := range []WireResponse{
		{Version: 1, RequestSHA256: strings.Repeat("a", 64), Accepted: true},
		{Version: 1, RequestSHA256: strings.Repeat("a", 64), Accepted: true, Discovery: &guestpreview.DiscoveryResult{}},
		{Version: 1},
	} {
		raw, _ := json.Marshal(v)
		f.Add(bridgeFrame(raw))
	}
	f.Add(bridgeFrame([]byte(`{"version":1,"accepted":true,"unknown":1}`)))
	f.Add(bridgeFrame([]byte(`{"version":1}{}`)))
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Add([]byte{0, 0, 0x40, 1, '{'})
	f.Fuzz(func(t *testing.T, stream []byte) {
		src := &fuzzCountingReader{r: bytes.NewReader(stream)}
		var got WireResponse
		var err error
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		err = ReadFrame(src, &got)
		runtime.ReadMemStats(&after)
		if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 32*guestpreview.MaxEnvelopeBytes {
			t.Fatalf("allocated %d bytes for a frame bounded by %d", alloc, guestpreview.MaxEnvelopeBytes)
		}
		if len(stream) >= 4 {
			n := binary.BigEndian.Uint32(stream[:4])
			if (n == 0 || n > guestpreview.MaxEnvelopeBytes) && (err == nil || src.n != 4) {
				t.Fatalf("declared %d: err=%v consumed=%d", n, err, src.n)
			}
			if err == nil && src.n != 4+int(n) {
				t.Fatalf("accepted frame consumed %d of %d", src.n, 4+n)
			}
		}
		if err != nil {
			return
		}
		body := stream[4:src.n]
		var wire bytes.Buffer
		if WriteFrame(&wire, got) == nil {
			var back WireResponse
			if ReadFrame(&wire, &back) != nil || !sameJSON(back, got) {
				t.Fatal("frame does not round trip")
			}
		}
		trimmed := bytes.TrimRight(body, " \t\r\n")
		if len(trimmed) > 2 && trimmed[len(trimmed)-1] == '}' && len(trimmed)+24 <= guestpreview.MaxEnvelopeBytes {
			extended := append(append([]byte{}, trimmed[:len(trimmed)-1]...), []byte(`,"fuzz_unknown_member":1}`)...)
			var x WireResponse
			if ReadFrame(bytes.NewReader(bridgeFrame(extended)), &x) == nil {
				t.Fatalf("unknown member accepted: %s", extended)
			}
		}
		if len(body)+2 <= guestpreview.MaxEnvelopeBytes {
			var x WireResponse
			if ReadFrame(bytes.NewReader(bridgeFrame(append(append([]byte{}, body...), ' ', '1'))), &x) == nil {
				t.Fatal("trailing JSON accepted")
			}
		}
	})
}

// sameJSON compares encodings: decoding cannot preserve nil-versus-empty
// slices or time.Location pointers, which DeepEqual would report.
func sameJSON(a, b any) bool {
	x, e1 := json.Marshal(a)
	y, e2 := json.Marshal(b)
	return e1 == nil && e2 == nil && bytes.Equal(x, y)
}
