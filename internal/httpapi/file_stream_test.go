package httpapi

import (
	"bytes"
	"context"
	"github.com/shapehost/shapebox/internal/guestfile"
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/machines"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestFileStreamGatewayPayloadIntegrityAndCancellation(t *testing.T) {
	data := bytes.Repeat([]byte("binary"), 64<<10)
	d := fs.Descriptor{Version: 2, TransferID: strings.Repeat("a", 32), CommandSHA256: strings.Repeat("b", 64), Size: int64(len(data)), ContentSHA256: guestfile.ContentHash(data)}
	for _, kind := range []string{"verified", "corrupt", "missing_terminal"} {
		bad := kind != "verified"
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			source, upload := net.Pipe()
			destination, download := net.Pipe()
			defer source.Close()
			defer upload.Close()
			defer destination.Close()
			defer download.Close()
			done := make(chan error, 1)
			go func() { done <- transferPayload(ctx, destination, source, d); destination.Close() }()
			sent := make(chan error, 1)
			go func() {
				if bad {
					wrong := d
					corrupt := append([]byte(nil), data...)
					if kind == "corrupt" {
						corrupt[0] ^= 1
						wrong.ContentSHA256 = guestfile.ContentHash(corrupt)
					} else {
						wrong.ContentSHA256 = guestfile.ContentHash([]byte("wrong"))
					}
					sent <- fs.SendPayload(upload, bytes.NewReader(corrupt), wrong)
				} else {
					sent <- fs.SendPayload(upload, bytes.NewReader(data), d)
				}
				upload.Close()
			}()
			var output bytes.Buffer
			e := fs.ReceivePayload(&output, download, d)
			relay := <-done
			<-sent
			if bad {
				if e == nil || relay == nil {
					t.Fatal("corrupt payload accepted")
				}
			} else if e != nil || relay != nil || !bytes.Equal(data, output.Bytes()) {
				t.Fatal(e, relay)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	source, upload := net.Pipe()
	destination, download := net.Pipe()
	defer upload.Close()
	defer download.Close()
	done := make(chan error, 1)
	go func() { done <- transferPayload(ctx, destination, source, d) }()
	cancel()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("canceled copy succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("copy did not join")
	}
}

// BRW-83: only a released transfer whose receipt carries the guest's typed
// failure answers a commit as target_exists. A commit after an ordinary
// release, or of a committed transfer, keeps its plain answer.
func TestPublishRefusedOnlyWithFailure(t *testing.T) {
	failed := fs.Receipt{State: "released", Failure: fs.FailureTargetExists}
	for _, tc := range []struct {
		name   string
		record machines.FileTransfer
		want   bool
	}{
		{"refused", machines.FileTransfer{Phase: "released", Receipt: &failed}, true},
		{"released", machines.FileTransfer{Phase: "released", Receipt: &fs.Receipt{State: "released"}}, false},
		{"released-no-receipt", machines.FileTransfer{Phase: "released"}, false},
		{"committed", machines.FileTransfer{Phase: "committed", Receipt: &fs.Receipt{State: "committed"}}, false},
		{"releasing-with-failure", machines.FileTransfer{Phase: "releasing", Receipt: &failed}, false},
	} {
		if got := publishRefused(tc.record); got != tc.want {
			t.Fatal(tc.name, got)
		}
	}
	w := httptest.NewRecorder()
	writePublishRefused(w, machines.FileTransfer{Phase: "released", Receipt: &failed})
	if w.Code != 409 || !strings.Contains(w.Body.String(), `"reason":"target_exists"`) || !strings.Contains(w.Body.String(), `"error":"conflict"`) {
		t.Fatal("refused answer", w.Code, w.Body.String())
	}
}
