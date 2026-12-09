package localhelper

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// deadlineRecorder lets http.ResponseController set the read deadline the
// handler requires, as the helper's real connection does.
type deadlineRecorder struct{ *httptest.ResponseRecorder }

func (deadlineRecorder) SetReadDeadline(time.Time) error { return nil }

func restoreWriteBody(metadata, payload []byte) []byte {
	var frame [4]byte
	binary.BigEndian.PutUint32(frame[:], uint32(len(metadata)))
	return append(append(append([]byte{}, frame[:]...), metadata...), payload...)
}

// fuzzGrantPlaceholder marks a corpus grant that the target re-signs on each
// run. A grant signed once at setup would expire during the run and differ
// per worker process, which makes coverage time- and process-dependent; the
// fuzzer then spends its time minimizing inputs that never reproduce.
const fuzzGrantPlaceholder = "fuzz-placeholder-grant"

func fuzzSigner(f *testing.F) *executiongrant.Signer {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x5e}, ed25519.SeedSize))
	der, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		f.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	if e != nil {
		f.Fatal(e)
	}
	return signer
}

// resignPlaceholder replaces a placeholder grant in well-formed metadata with
// a grant signed now for the metadata's own command; any other body is
// returned unchanged.
func resignPlaceholder(body []byte, signer *executiongrant.Signer) []byte {
	if len(body) < 4 {
		return body
	}
	n := int(binary.BigEndian.Uint32(body[:4]))
	if n < 1 || n > len(body)-4 {
		return body
	}
	var in RuntimePublicationRestoreWriteRequest
	d := json.NewDecoder(bytes.NewReader(body[4 : 4+n]))
	d.DisallowUnknownFields()
	if d.Decode(&in) != nil || d.Decode(&struct{}{}) != io.EOF || in.Grant.Signature != fuzzGrantPlaceholder {
		return body
	}
	c := in.Command
	grant, e := signer.SignPublicationRestore(executiongrant.PublicationRestoreWriteScope, c.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, time.Now().UTC())
	if e != nil {
		return body
	}
	in.Grant = grant
	metadata, e := json.Marshal(in)
	if e != nil {
		return body
	}
	return append(restoreWriteBody(metadata, nil), body[4+n:]...)
}

// FuzzPublicationRestoreWrite feeds node-agent framed import chunks to the
// helper (root) over its socket. The node agent is less privileged than the
// helper: a declared metadata length above 64 KiB, or inconsistent with the
// request length, is refused before allocation; nothing reaches the import
// manager unless the metadata is strict, the grant verifies and the payload's
// length and digest match; at most one chunk is written per request, and
// allocation stays proportional to the actual request, never to a declared
// length.
func FuzzPublicationRestoreWrite(f *testing.F) {
	c, g := publicationImportFixture(f)
	signer := fuzzSigner(f)
	grant := executiongrant.Grant{Signature: fuzzGrantPlaceholder}
	payload := bytes.Repeat([]byte{3}, 4096)
	sum := sha256.Sum256(payload)
	in := RuntimePublicationRestoreWriteRequest{Command: c, Grant: grant, Role: "root", Bytes: int64(len(payload)), SHA256: hex.EncodeToString(sum[:])}
	metadata, _ := json.Marshal(in)
	f.Add(restoreWriteBody(metadata, payload))
	in.Role = "data"
	metadata, _ = json.Marshal(in)
	f.Add(restoreWriteBody(metadata, payload))
	f.Add(restoreWriteBody(append(metadata[:len(metadata)-1], []byte(`,"unknown":true}`)...), payload))
	f.Add(append([]byte{0, 1, 0, 1}, metadata...))
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, '{', '}'})
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > 4+65536+8192 { // chunks above the 4 KiB fixture extent are refused; larger bodies only slow the fuzzer
			return
		}
		body = resignPlaceholder(body, signer)
		fake := &publicationImportFake{}
		h := &runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.NodeID, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) { return g, nil }}
		r := httptest.NewRequest(http.MethodPost, publicationRestorePrefix+"write", bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/octet-stream")
		w := deadlineRecorder{httptest.NewRecorder()}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		h.ServeHTTP(w, r)
		runtime.ReadMemStats(&after)
		if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 4*uint64(len(body))+(1<<20) {
			t.Fatalf("allocated %d bytes for a %d-byte request", alloc, len(body))
		}
		status, writes := w.Code, fake.writes.Load()
		switch status {
		case 200, 400, 403, 409, 503:
		default:
			t.Fatalf("unexpected status %d", status)
		}
		if writes > 1 || (writes == 1) != (status == 200) {
			t.Fatalf("status %d with %d writes", status, writes)
		}
		if status != 200 {
			return
		}
		n := int(binary.BigEndian.Uint32(body[:4]))
		var got RuntimePublicationRestoreWriteRequest
		if json.Unmarshal(body[4:4+n], &got) != nil {
			t.Fatal("wrote a chunk whose metadata does not decode")
		}
		chunk := body[4+n:]
		s := sha256.Sum256(chunk)
		// The grant was verified by the handler for the metadata's own command;
		// the command may differ from this process's fixture (the fixture
		// takes the time, and seeds come from the coordinator process).
		if int64(len(chunk)) != got.Bytes || hex.EncodeToString(s[:]) != got.SHA256 || got.Command.NodeID != c.NodeID {
			t.Fatalf("wrote a chunk that differs from its binding: len %d bytes %d node %q", len(chunk), got.Bytes, got.Command.NodeID)
		}
	})
}
