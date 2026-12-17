package previeworigin

import (
	"context"
	"testing"
	"time"
)

// Use verified TLS connections with an unread client. A normal TLS Close
// would wait for the test transport's five-second deadline.
func testCustomerIdle(t *testing.T, now time.Time, project string, open func() (*customerConnection, string)) {
	t.Helper()
	for _, mode := range []string{"withdraw", "stalled", "expiry", "parent", "wrong_generation"} {
		c, host := open()
		t.Run("idle_"+mode, func(t *testing.T) {
			parent, stop := context.WithCancel(context.Background())
			defer stop()
			child, cancel := context.WithCancel(context.Background())
			defer cancel()
			route := customerRoute{project, project, "app", host, 11, now.Add(time.Hour)}
			if mode == "wrong_generation" {
				route.generation++
			}
			if mode == "expiry" {
				route.expires = now.Add(100 * time.Millisecond)
			}
			entered := make(chan struct{})
			released := make(chan struct{})
			defer func() {
				select {
				case <-released:
				default:
					close(released)
				}
			}()
			calls := 0
			authorized := func(ctx context.Context) bool {
				calls++
				if calls == 1 {
					close(entered)
				}
				if mode == "stalled" {
					// Even a callback ignoring cancellation must not keep the socket open.
					<-released
					return true
				}
				return mode != "withdraw" || calls == 1
			}
			read, write := make(chan error, 1), make(chan error, 1)
			go func() { _, err := c.conn.Read(make([]byte, 1)); read <- err }()
			go func() { _, err := c.conn.Write([]byte{1}); write <- err }()
			done := make(chan struct{})
			go func() { c.monitorIdle(parent, route, authorized, cancel); close(done) }()
			limit := time.After(2 * time.Second)
			select {
			case <-entered:
			case <-limit:
				t.Fatal("missing initial check")
			}
			if mode == "parent" {
				stop()
			}
			for _, result := range []chan error{read, write} {
				select {
				case err := <-result:
					if err == nil {
						t.Fatal("traffic succeeded after refusal")
					}
				case <-limit:
					t.Fatal("blocked TLS traffic survived refusal")
				}
			}
			if child.Err() == nil {
				t.Fatal("transport closed before attachment cancellation")
			}
			close(released)
			select {
			case <-done:
			case <-limit:
				t.Fatal("monitor did not finish")
			}
			if mode == "withdraw" && calls != 2 {
				t.Fatalf("expected one idle recheck, got %d checks", calls)
			}
		})
	}
}
