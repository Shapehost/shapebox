package localhelper

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/snapshotexport"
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
	key, e := executiongrant.GenerateKey()
	if e != nil {
		f.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		f.Fatal(e)
	}
	grant, e := signer.SignPublicationRestore(executiongrant.PublicationRestoreWriteScope, c.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, time.Now().UTC())
	if e != nil {
		f.Fatal(e)
	}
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
		if int64(len(chunk)) != got.Bytes || hex.EncodeToString(s[:]) != got.SHA256 || got.Command.SHA256() != c.SHA256() {
			t.Fatal("wrote a chunk that differs from its binding")
		}
	})
}
