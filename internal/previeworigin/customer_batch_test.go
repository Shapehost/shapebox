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
