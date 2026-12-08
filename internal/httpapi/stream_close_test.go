package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/desktoprelay"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/noderelay"
)

func TestStreamRefusalMapsEveryStoreRefusal(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want streamClose
	}{
		{machines.ErrAttachmentBusy, closeAttachmentBusy},
		{fmt.Errorf("consume: %w", machines.ErrAttachmentBusy), closeAttachmentBusy},
		{machines.ErrTicketExpired, closeTicketExpired},
		{machines.ErrTicketUsed, closeTicketUsed},
		{machines.ErrStreamRevoked, closeRevoked},
		{machines.ErrStreamEnded, closeSessionEnded},
		{machines.ErrGenerationChanged, closeGenerationMismatch},
		{machines.ErrUnauthorized, closeUnauthorized},
		{machines.ErrRawAndroidAccess, closeUnauthorized},
		{machines.ErrInvalid, closeUnauthorized},
		{auth.ErrUnauthorized, closeUnauthorized},
		{machines.ErrQuotaExceeded, closeCapacity},
		{machines.ErrNoCapacity, closeCapacity},
		{machines.ErrConflict, closeSessionUnavailable},
		{machines.ErrExecJobLimit, closeSessionUnavailable},
		{context.DeadlineExceeded, closeServerError},
		{errors.New("database down"), closeServerError},
	} {
		if got := streamRefusal(tc.err); got != tc.want {
			t.Errorf("%v: %v, want %v", tc.err, got, tc.want)
		}
	}
	// Typed refusals keep their HTTP class.
	for _, e := range []error{machines.ErrAttachmentBusy, machines.ErrTicketExpired, machines.ErrTicketUsed, machines.ErrStreamRevoked, machines.ErrStreamEnded, machines.ErrGenerationChanged} {
		if !errors.Is(e, machines.ErrConflict) || errors.Is(e, machines.ErrUnauthorized) {
			t.Errorf("%v must wrap only ErrConflict", e)
		}
	}
}

var closeTableRow = regexp.MustCompile("(?m)^\\| (\\d{4}) \\| `([a-z_]+)` \\|")

// The Go table, the three dashboard clients and the operator documentation
// list the same reasons with the same codes.
func TestStreamCloseReasonsAreOneDocumentedContract(t *testing.T) {
	want := map[string]int{}
	codes := map[websocket.StatusCode]bool{}
	for _, r := range streamCloseReasons {
		if !regexp.MustCompile(`^[a-z_]{1,32}$`).MatchString(r.Reason) || want[r.Reason] != 0 || codes[r.Code] {
			t.Fatalf("reason %q code %d is not a unique short token", r.Reason, r.Code)
		}
		if (r.Code < 4000 || r.Code > 4999) && r != closeServerShutdown {
			t.Fatalf("%q uses code %d outside the private range", r.Reason, r.Code)
		}
		want[r.Reason], codes[r.Code] = int(r.Code), true
	}
	if len(want) != 16 {
		t.Fatal("reason count changed; update docs/operator/stream-close-reasons.md and the dashboard", len(want))
	}
	for _, file := range []string{"desktop_ui.js", "terminal_controller.js", "file_stream_controller.js"} {
		b, e := os.ReadFile(file)
		if e != nil {
			t.Fatal(e)
		}
		m := regexp.MustCompile(`STREAM_CLOSE_CODES ?= ?Object\.freeze\(\{([^}]*)\}\)`).FindSubmatch(b)
		if m == nil {
			t.Fatal(file, "has no STREAM_CLOSE_CODES table")
		}
		got := map[string]int{}
		for _, pair := range regexp.MustCompile(`(\w+):(\d+)`).FindAllSubmatch(m[1], -1) {
			got[string(pair[1])], _ = strconv.Atoi(string(pair[2]))
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("%s: %v, want %v", file, got, want)
		}
	}
	doc, e := os.ReadFile("../../docs/operator/stream-close-reasons.md")
	if e != nil {
		t.Fatal(e)
	}
	got := map[string]int{}
	for _, row := range closeTableRow.FindAllSubmatch(doc, -1) {
		got[string(row[2])], _ = strconv.Atoi(string(row[1]))
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("documented %v, want %v", got, want)
	}
}

type unwrapOnly struct{ http.ResponseWriter }

func (u unwrapOnly) Unwrap() http.ResponseWriter { return u.ResponseWriter }

// closeServer runs serve on an accepted browser stream and returns the
// server's handler-side duration through done.
func closeServer(t *testing.T, serve func(*websocket.Conn, *streamCloser)) (string, <-chan time.Duration) {
	t.Helper()
	done := make(chan time.Duration, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, sc, e := acceptBrowserStream(unwrapOnly{w}, r, "test-v1")
		if e != nil {
			t.Error(e)
			return
		}
		defer c.CloseNow()
		start := time.Now()
		serve(c, sc)
		done <- time.Since(start)
	}))
	t.Cleanup(server.Close)
	return "ws" + strings.TrimPrefix(server.URL, "http"), done
}

func dialTest(t *testing.T, url string) *websocket.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, _, e := websocket.Dial(ctx, url, &websocket.DialOptions{Subprotocols: []string{"test-v1"}})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.CloseNow() })
	return c
}

func readClose(t *testing.T, c *websocket.Conn) websocket.CloseError {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var e error
	for e == nil {
		_, _, e = c.Read(ctx)
	}
	var closed websocket.CloseError
	if !errors.As(e, &closed) {
		t.Fatal("no close frame:", e)
	}
	return closed
}

func TestStreamCloserSendsOneTypedFrameFirstReasonWins(t *testing.T) {
	url, done := closeServer(t, func(c *websocket.Conn, sc *streamCloser) {
		sc.close(closeAttachmentBusy)
		sc.close(closeServerError)
		if got := sc.reasonOr(closeServerError); got != closeAttachmentBusy {
			t.Error("reasonOr", got)
		}
	})
	got := readClose(t, dialTest(t, url))
	if got.Code != 4409 || got.Reason != "attachment_busy" {
		t.Fatal(got)
	}
	if d := <-done; d > time.Second {
		t.Fatal("close with a responsive peer took", d)
	}
}

// A peer that never answers the close handshake cannot hold the handler (and
// with it the stream slot and attachment) for the library's 10 s handshake.
func TestStreamCloserBoundsAnUnresponsivePeer(t *testing.T) {
	url, done := closeServer(t, func(c *websocket.Conn, sc *streamCloser) { sc.close(closeRevoked) })
	c := dialTest(t, url)
	d := <-done
	if d < streamCloseGrace-50*time.Millisecond || d > streamCloseGrace+time.Second {
		t.Fatal("handler exit after", d)
	}
	// The frame was written before the transport closed.
	got := readClose(t, c)
	if got.Code != 4403 || got.Reason != "revoked" {
		t.Fatal(got)
	}
}

// closeAfter replaces a read deadline: an expired read context would drop the
// socket without a frame.
func TestStreamCloserCloseAfterInterruptsAStalledRead(t *testing.T) {
	url, done := closeServer(t, func(c *websocket.Conn, sc *streamCloser) {
		stop := sc.closeAfter(100*time.Millisecond, closeIdle)
		defer stop()
		if _, _, e := c.Read(context.Background()); e == nil {
			t.Error("read survived the idle close")
		}
	})
	got := readClose(t, dialTest(t, url))
	if got.Code != 4001 || got.Reason != "idle_timeout" {
		t.Fatal(got)
	}
	if d := <-done; d > 2*time.Second {
		t.Fatal("stalled read released after", d)
	}
}

// A relay that closes its browser side sends relay_ended unless a reason was
// already sent; the previously deferred CloseNow sent no frame at all.
func TestClosingConnSendsTheRelayFallback(t *testing.T) {
	for _, first := range []*streamClose{nil, &closeUnauthorized} {
		url, done := closeServer(t, func(c *websocket.Conn, sc *streamCloser) {
			if first != nil {
				sc.close(*first)
			}
			stream := closingConn{Conn: desktoprelay.Stream(context.Background(), c), closer: sc, fallback: closeRelayEnded}
			stream.Close()
		})
		want := closeRelayEnded
		if first != nil {
			want = *first
		}
		got := readClose(t, dialTest(t, url))
		if got.Code != want.Code || got.Reason != want.Reason {
			t.Fatal(got, want)
		}
		<-done
	}
}

// A preferred reason wins over the reason a later close (the relay teardown)
// is called with.
func TestStreamCloserPreferredReasonWinsOverTeardownFallback(t *testing.T) {
	url, done := closeServer(t, func(c *websocket.Conn, sc *streamCloser) {
		sc.prefer(closeRevoked)
		sc.prefer(closeIdle)
		closingConn{Conn: desktoprelay.Stream(context.Background(), c), closer: sc, fallback: closeRelayEnded}.Close()
		sc.close(closeServerError)
		if got := sc.reasonOr(closeServerError); got != closeRevoked {
			t.Error("reasonOr", got)
		}
	})
	got := readClose(t, dialTest(t, url))
	if got.Code != closeRevoked.Code || got.Reason != closeRevoked.Reason {
		t.Fatal(got)
	}
	<-done
}

func TestShutdownOr(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	if shutdownOr(ctx, closeRevoked) != closeRevoked {
		t.Fatal("live gateway")
	}
	cancel()
	if shutdownOr(ctx, closeRevoked) != closeServerShutdown {
		t.Fatal("stopped gateway")
	}
}

// A node call that timed out on a live relay connection closes only its stream,
// typed node_timeout; every other untyped node failure stays node_unavailable.
func TestNodeCallFailureMapsAnswerTimeout(t *testing.T) {
	timeout := fmt.Errorf("open: %w", noderelay.ErrAnswerTimeout)
	capacity := errors.New("capacity")
	for _, c := range []struct {
		e    error
		want streamClose
	}{
		{timeout, closeNodeTimeout},
		{fmt.Errorf("renew: %w", noderelay.ErrAnswerBacklog), closeNodeTimeout},
		{noderelay.ErrReconnecting, closeNodeUnavailable},
		{errors.New("unavailable"), closeNodeUnavailable},
		{capacity, closeCapacity},
	} {
		if got := nodeOpenRefusal(c.e, capacity); got != c.want {
			t.Fatal("open", c.e, got)
		}
		if c.want != closeCapacity {
			if got := nodeCallFailure(c.e); got != c.want {
				t.Fatal("renewal", c.e, got)
			}
		}
	}
}
