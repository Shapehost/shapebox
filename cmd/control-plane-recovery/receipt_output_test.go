package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"testing"

	"github.com/shapehost/shapebox/internal/cprecovery"
)

type incompleteOutput struct{ err error }

func (w incompleteOutput) Write(p []byte) (int, error) { return len(p) - 1, w.err }

func TestRestoreReceiptOutput(t *testing.T) {
	r := cprecovery.Receipt{Completed: true, Mode: cprecovery.ModeTakeover, CleanupSyncUnconfirmed: true, TargetOrigin: "https://restore.example"}
	want, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := emit(&out, r); err != nil || !bytes.Equal(out.Bytes(), append(want, '\n')) {
		t.Fatal("restore stdout differs from persisted encoding", err)
	}
	for _, failure := range []error{nil, io.ErrClosedPipe} {
		want := failure
		if want == nil {
			want = io.ErrShortWrite
		}
		if err := emit(incompleteOutput{failure}, r); !errors.Is(err, want) {
			t.Fatalf("output failure: got %v want %v", err, want)
		}
	}
	if err := emit(io.Discard, make(chan int)); err == nil {
		t.Fatal("accepted encoding failure")
	}
}
