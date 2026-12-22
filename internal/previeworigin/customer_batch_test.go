package previeworigin

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"testing"
	"time"
)

func testCustomerBatch(t *testing.T, now time.Time, project string, open func() (*customerConnection, *tls.Conn, string)) {
	t.Helper()
	testCustomerRequestBatch(t, now, project, open)
	for _, mode := range []string{"attachment", "generation", "cancel_during_check", "stalled_check", "blocked_write"} {
		c, client, host := open()
		t.Run("batch_"+mode, func(t *testing.T) {
			parent, stop := context.WithCancel(context.Background())
			defer stop()
			attachment, cancel := context.WithCancel(parent)
			defer cancel()
			route := customerRoute{project, project, "app", host, 11, now.Add(time.Hour)}
			first := bytes.Repeat([]byte{1}, 32<<10)
			guest := bytes.NewReader(append(first, 2))
			read := make(chan error, 1)
			got := make([]byte, len(first))
			go func() { _, err := io.ReadFull(client, got); read <- err }()
			checked := 0
			n, err := c.forwardBatch(attachment, route, func(context.Context) bool {
				checked++
				return guest.Len() == 1
			}, cancel, guest)
			if n != len(first) || err != nil || checked != 1 || attachment.Err() != nil {
				t.Fatalf("first batch: n=%d err=%v checks=%d attachment=%v", n, err, checked, attachment.Err())
			}
			if err := <-read; err != nil || !bytes.Equal(got, first) {
				t.Fatalf("first batch read: %v", err)
			}

			if mode == "generation" {
				route.generation++
			}
			if mode == "blocked_write" {
				route.expires = now.Add(100 * time.Millisecond)
			}
			authorized := func(ctx context.Context) bool {
				checked++
				if guest.Len() != 0 {
					t.Fatal("checked before reading pending bytes")
				}
				switch mode {
				case "attachment":
					return false
				case "cancel_during_check":
					stop()
				case "stalled_check":
					select {
					case <-attachment.Done():
					case <-time.After(2 * time.Second):
						t.Fatal("stalled callback kept the attachment open")
					}
				}
				return true
			}
			start := time.Now()
			n, err = c.forwardBatch(attachment, route, authorized, cancel, guest)
			if n != 0 || err == nil || checked != 2 || attachment.Err() == nil || time.Since(start) >= 2*time.Second {
				t.Fatalf("second batch: n=%d err=%v checks=%d attachment=%v", n, err, checked, attachment.Err())
			}
			if mode != "blocked_write" && !errors.Is(err, ErrInvalid) {
				t.Fatalf("expected refusal, got %v", err)
			}
			if n, err := client.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
				t.Fatalf("after refusal: read %d bytes, error %v", n, err)
			}
		})
	}
}

func testCustomerRequestBatch(t *testing.T, now time.Time, project string, open func() (*customerConnection, *tls.Conn, string)) {
	t.Helper()
	for _, mode := range []string{"attachment", "withdrawal", "blocked_guest"} {
		c, client, host := open()
		t.Run("request_batch_"+mode, func(t *testing.T) {
			attachment, cancel := context.WithCancel(t.Context())
			defer cancel()
			route := customerRoute{project, project, "app", host, 11, now.Add(time.Hour)}
			checked := 0
			authorized := func(context.Context) bool {
				checked++
				return checked == 1 || mode != "attachment"
			}
			send := func(marker string, dst io.Writer) (int, error) {
				t.Helper()
				sent := make(chan error, 1)
				go func() { _, err := client.Write([]byte(marker)); sent <- err }()
				n, err := c.forwardRequestBatch(attachment, route, authorized, cancel, dst)
				if e := <-sent; e != nil {
					t.Fatalf("client write: %v", e)
				}
				return n, err
			}
			var guest bytes.Buffer
			n, err := send("first", &guest)
			if n != 5 || err != nil || checked != 1 || guest.String() != "first" || attachment.Err() != nil {
				t.Fatalf("first request: n=%d err=%v checks=%d guest=%q attachment=%v", n, err, checked, guest.String(), attachment.Err())
			}

			var dst io.Writer = &guest
			if mode == "withdrawal" {
				current := c.listener.current
				defer func() { c.listener.current = current }()
				c.listener.current = func(context.Context, string, string, int64) bool { return false }
			}
			if mode == "blocked_guest" {
				route.expires = now.Add(100 * time.Millisecond)
				reader, writer := io.Pipe()
				defer reader.Close()
				defer writer.Close()
				// The gateway owns guest I/O and closes it on attachment cancellation.
				defer context.AfterFunc(attachment, func() { reader.Close() })()
				defer time.AfterFunc(2*time.Second, func() { reader.Close() }).Stop()
				dst = writer
			}
			start := time.Now()
			n, err = send("second", dst)
			if n != 0 || checked != 2 || guest.String() != "first" || attachment.Err() == nil || time.Since(start) >= 2*time.Second {
				t.Fatalf("second request: n=%d err=%v checks=%d guest=%q attachment=%v", n, err, checked, guest.String(), attachment.Err())
			}
			want := ErrInvalid
			if mode == "blocked_guest" {
				want = io.ErrClosedPipe
			}
			if !errors.Is(err, want) {
				t.Fatalf("expected %v, got %v", want, err)
			}
			if n, err := client.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
				t.Fatalf("after refusal: read %d bytes, error %v", n, err)
			}
		})
	}
}
