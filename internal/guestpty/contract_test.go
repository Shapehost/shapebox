package guestpty

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func fixture() Request {
	return Request{Version: 1, Op: "open", Identity: Identity{SessionID: strings.Repeat("1", 32), OpenID: strings.Repeat("2", 32), ProjectID: strings.Repeat("3", 32), MachineID: strings.Repeat("4", 32), AssignmentID: strings.Repeat("5", 32), StartOperationID: strings.Repeat("6", 32), StartCommandSHA256: strings.Repeat("a", 64), NodeID: "node-a", NodeGenerationSHA256: strings.Repeat("b", 64), MachineGeneration: 1, AssignmentEpoch: 1, AgentEpoch: strings.Repeat("7", 32)}, Open: &OpenSpec{Rows: 24, Cols: 80, IdleTimeoutMS: 60000, MaxLifetimeMS: 3600000}}
}
func TestRequestsBoundedAndStrict(t *testing.T) {
	q := fixture()
	if q.Validate() != nil {
		t.Fatal("valid open")
	}
	for _, mutate := range []func(*Request){func(r *Request) { r.Open.Rows = 513 }, func(r *Request) { r.Open.IdleTimeoutMS = 0 }, func(r *Request) { r.Open.MaxLifetimeMS = MaxLifetimeMS + 1 }, func(r *Request) { r.Data = []byte("x") }, func(r *Request) { r.Identity.AgentEpoch = "bad" }, func(r *Request) { r.Identity.MachineGeneration = 0 }} {
		r := fixture()
		mutate(&r)
		if r.Validate() == nil {
			t.Fatal("accepted invalid request", r.Op)
		}
	}
	q.Open = nil
	q.Op = "input"
	q.WriterLease = strings.Repeat("8", 32)
	q.Sequence = 1
	q.Data = bytes.Repeat([]byte{255}, MaxInputBytes)
	if q.Validate() != nil {
		t.Fatal("max input")
	}
	b, _ := q.Canonical()
	if len(b) > 65536 {
		t.Fatal("frame overflow")
	}
	q.Data = append(q.Data, 0)
	if q.Validate() == nil {
		t.Fatal("oversized input")
	}
	q = fixture()
	q.Open = nil
	q.Op = "read"
	q.MaxBytes = MaxReadBytes
	q.Cursor = 1
	if q.Validate() != nil {
		t.Fatal("valid read")
	}
	q.WriterLease = strings.Repeat("8", 32)
	if q.Validate() == nil {
		t.Fatal("mixed payload")
	}
}
func TestCanonicalBinding(t *testing.T) {
	q := fixture()
	h, _ := q.SHA256()
	for _, mutate := range []func(*Request){func(r *Request) { r.Identity.MachineGeneration++ }, func(r *Request) { r.Identity.AssignmentEpoch++ }, func(r *Request) { r.Identity.AgentEpoch = strings.Repeat("9", 32) }, func(r *Request) { r.Open.Cols++ }, func(r *Request) { r.Identity.OpenID = strings.Repeat("8", 32) }} {
		r := fixture()
		mutate(&r)
		other, e := r.SHA256()
		if e != nil || other == h {
			t.Fatal("unbound field", e)
		}
	}
	q.Open = nil
	q.Op = "input"
	q.Sequence = 1
	q.WriterLease = strings.Repeat("8", 32)
	q.Data = []byte("one")
	h, _ = q.SHA256()
	q.Data = []byte("two")
	other, _ := q.SHA256()
	if h == other {
		t.Fatal("input data not hashed")
	}
}
func TestResultCursorAndPrivacy(t *testing.T) {
	q := fixture()
	q.Open = nil
	q.Op = "read"
	q.MaxBytes = MaxReadBytes
	h, _ := q.SHA256()
	r := Result{Version: 1, SessionID: q.Identity.SessionID, AgentEpoch: q.Identity.AgentEpoch, RequestSHA256: h, Status: "running", NextOffset: MaxReadBytes, Data: bytes.Repeat([]byte{0xff}, MaxReadBytes)}
	if e := r.ValidateFor(q); e != nil {
		t.Fatal(e)
	}
	b, _ := json.Marshal(r)
	if len(b) > 65536 {
		t.Fatal("frame overflow")
	}
	r.Status = "gap"
	r.Data = nil
	r.FirstOffset = 1
	r.NextOffset = 1
	r.ErrorCode = "output_gap"
	if e := r.ValidateFor(q); e != nil {
		t.Fatal(e)
	}
	r.Closed = true
	if err := r.ValidateFor(q); err != nil {
		t.Fatal("closed output gap", err)
	}
	code := 7
	r.ExitCode = &code
	if r.ValidateFor(q) == nil {
		t.Fatal("gap reported unverified exit code")
	}
	r.Closed, r.ExitCode = false, nil
	r.Data = []byte("private")
	if r.ValidateFor(q) == nil {
		t.Fatal("gap leaked bytes")
	}
	r.Data = nil
	r.FirstOffset = 0
	r.NextOffset = 0
	r.Status = "rejected"
	r.ErrorCode = "stale_epoch"
	if r.ValidateFor(q) != nil {
		t.Fatal("rejection")
	}
	r.WriterLease = strings.Repeat("a", 32)
	if r.ValidateFor(q) == nil {
		t.Fatal("rejection leaked lease")
	}
}

func TestReadCursorCannotSkipUndeliveredBytes(t *testing.T) {
	q := fixture()
	q.Open = nil
	q.Op = "read"
	q.Cursor = 10
	q.MaxBytes = 16
	h, _ := q.SHA256()
	r := Result{Version: 1, SessionID: q.Identity.SessionID, AgentEpoch: q.Identity.AgentEpoch, RequestSHA256: h, Status: "running", FirstOffset: 0, NextOffset: 12, Data: []byte("ok")}
	if e := r.ValidateFor(q); e != nil {
		t.Fatal(e)
	}
	r.NextOffset = 20
	if r.ValidateFor(q) == nil {
		t.Fatal("skipped buffered bytes")
	}
	r.Data = nil
	r.NextOffset = 11
	if r.ValidateFor(q) == nil {
		t.Fatal("empty read skipped bytes")
	}
	r.NextOffset = 10
	if e := r.ValidateFor(q); e != nil {
		t.Fatal(e)
	}
	r.Status = "rejected"
	r.ErrorCode = "busy"
	r.NextOffset = 0
	r.Rows = 24
	r.Cols = 80
	if r.ValidateFor(q) == nil {
		t.Fatal("rejected response metadata")
	}
}

func TestCloseResultDistinguishesNaturalExit(t *testing.T) {
	q := fixture()
	q.Open = nil
	q.Op = "close"
	h, err := q.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	r := Result{Version: Version, SessionID: q.Identity.SessionID, AgentEpoch: q.Identity.AgentEpoch, RequestSHA256: h, Status: "closed", Closed: true}
	if err := r.ValidateFor(q); err != nil {
		t.Fatal(err)
	}
	exit := 9
	r.ExitCode = &exit
	if r.ValidateFor(q) == nil {
		t.Fatal("closed result claimed a natural exit code")
	}
	r.Status = "exited"
	if err := r.ValidateFor(q); err != nil {
		t.Fatal(err)
	}
}
