package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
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

func TestCommittedRestoreClosedOutput(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_CLOSED_RECEIPT_OUTPUT") == "1" {
		emitCommittedRestore(cprecovery.Receipt{Completed: true})
		os.Exit(0)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestCommittedRestoreClosedOutput$")
	cmd.Env = append(os.Environ(), "SHAPEBOX_TEST_CLOSED_RECEIPT_OUTPUT=1")
	var stderr bytes.Buffer
	cmd.Stdout = w
	cmd.Stderr = &stderr
	err = cmd.Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || !bytes.Contains(stderr.Bytes(), []byte("restore committed but receipt output failed")) {
		t.Fatalf("missing post-commit warning: %v %q", err, stderr.String())
	}
}
