package guestfile

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"
)

func strictFileResult(raw []byte) (Result, bool) {
	var r Result
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || d.Decode(&struct{}{}) != io.EOF {
		return Result{}, false
	}
	return r, true
}

func fuzzFileCommand(get bool) Command {
	c := sampleCommand()
	if get {
		c.Action, c.Size, c.ContentSHA256, c.Data = ActionGet, 0, "", nil
	}
	return c
}

// FuzzResultValidateFor checks the host's acceptance of a guest file result
// (hostruntime guest file round trip). File bytes and digests come from an
// untrusted guest: an accepted get result must carry exactly the bytes its
// size and digest name, within the single-frame bound; an accepted put result
// must echo the command's size and digest and carry no data.
func FuzzResultValidateFor(f *testing.F) {
	at := time.Date(2026, 11, 13, 12, 0, 1, 0, time.UTC)
	for _, get := range []bool{false, true} {
		c := fuzzFileCommand(get)
		h, _ := c.SHA256()
		ok := Result{Version: 1, FileID: c.FileID, CommandSHA256: h, Status: "completed", Size: 3, ContentSHA256: ContentHash([]byte{0, 1, 255}), StartedAt: at, CompletedAt: at.Add(time.Second)}
		if get {
			ok.Data = []byte{0, 1, 255}
		}
		for _, r := range []Result{ok, {Version: 1, FileID: c.FileID, CommandSHA256: h, Status: "rejected", ErrorCode: "not_found", CompletedAt: at}} {
			raw, _ := json.Marshal(r)
			f.Add(raw, get)
		}
	}
	f.Add([]byte(`{"version":1,"file_id":"`+strings.Repeat("1", 32)+`","status":"completed","data":"AAEC","size":3,"extra":1}`), true)
	f.Fuzz(func(t *testing.T, raw []byte, get bool) {
		c := fuzzFileCommand(get)
		r, ok := strictFileResult(raw)
		if !ok || r.ValidateFor(c) != nil {
			return
		}
		h, _ := c.SHA256()
		if r.FileID != c.FileID || r.CommandSHA256 != h || len(r.Data) > MaxFileBytes {
			t.Fatal("accepted a result for another command or above the bound")
		}
		if r.Status == "completed" {
			if get && (r.Size != len(r.Data) || r.ContentSHA256 != ContentHash(r.Data)) {
				t.Fatalf("get result size %d data %d digest mismatch", r.Size, len(r.Data))
			}
			if !get && (len(r.Data) != 0 || r.Size != c.Size || r.ContentSHA256 != c.ContentSHA256) {
				t.Fatal("put result carries data or another digest")
			}
		} else if len(r.Data) != 0 || r.Size != 0 || r.ContentSHA256 != "" {
			t.Fatal("refusal carries content")
		}
		back, _ := json.Marshal(r)
		if len(back) > MaxEnvelopeBytes {
			t.Fatalf("accepted %d-byte envelope", len(back))
		}
		again, ok := strictFileResult(back)
		if !ok || again.ValidateFor(c) != nil {
			t.Fatal("accepted result does not round trip")
		}
	})
}
