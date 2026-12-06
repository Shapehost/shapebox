// Lab-only fault matrix S1 client (BRW-24 terminal relay stress;
// docs/runbooks/m3-fault-drivers-p1-s1-v1-n1.md). It opens one light observer
// terminal stream in another project, then 2..4 terminal streams on the one
// stress fixture machine that issue back-to-back `read` calls for a bounded
// time, and records how each stream ends. The bound it drives is the node
// terminal relay's call window: two calls per node connection, shared per
// project (internal/terminalrelay/broker.go, Call; BRW-81). The stress
// project holds one of the two slots, so its calls wait for each other and
// the observer's project keeps the other. Every stream closes on its own
// typed close; nothing is retried. Credentials and tickets stay in memory.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/ccycv/agents-cloud/scripts/lab/faultclient"
	"github.com/coder/websocket"
)

const protocol = "agents-cloud-terminal-v1"

type options struct {
	origin, ca, receipt                       string
	stressState, stressProject, stressMachine string
	obsState, obsProject, obsMachine          string
	streams                                   int
	duration                                  time.Duration
	scope                                     faultclient.Scope
}

func parse(args []string) (options, error) {
	var o options
	f := flag.NewFlagSet("terminal-stress-client", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&o.origin, "origin", "", "dashboard origin through the tunnel (https://127.0.0.1:18443)")
	f.StringVar(&o.ca, "ca-file", "", "dashboard CA PEM")
	f.StringVar(&o.receipt, "receipt", "", "receipt path, created once")
	f.StringVar(&o.stressState, "state-dir", "", "stress account CLI state directory")
	f.StringVar(&o.stressProject, "project", "", "stress project ID")
	f.StringVar(&o.stressMachine, "machine", "", "stress fixture machine ID")
	f.StringVar(&o.obsState, "observer-state-dir", "", "observer account CLI state directory (another project)")
	f.StringVar(&o.obsProject, "observer-project", "", "observer project ID")
	f.StringVar(&o.obsMachine, "observer-machine", "", "observer machine ID")
	f.IntVar(&o.streams, "streams", 4, "stress streams 2..4")
	f.DurationVar(&o.duration, "duration", 60*time.Second, "stress time 10s..120s")
	f.StringVar(&o.scope.Run, "run", "", "window run ID")
	f.StringVar(&o.scope.Boot, "boot-id", "", "lab02 boot ID observed before the case")
	f.StringVar(&o.scope.Confirm, "lab-confirm", "", "exactly s1:<machine>:<run>")
	if f.Parse(args) != nil || f.NArg() != 0 {
		return o, faultclient.ErrInvalid
	}
	o.scope.Case, o.scope.Target = "s1", o.stressMachine
	if o.scope.Check() != nil || o.streams < 2 || o.streams > 4 || o.duration < 10*time.Second || o.duration > 120*time.Second {
		return o, faultclient.ErrInvalid
	}
	if _, e := faultclient.LoopbackOrigin(o.origin); e != nil {
		return o, e
	}
	for _, id := range []string{o.stressProject, o.obsProject, o.obsMachine} {
		if !faultclient.ID(id) {
			return o, faultclient.ErrInvalid
		}
	}
	if o.stressProject == o.obsProject || o.stressMachine == o.obsMachine || o.stressState == o.obsState || o.receipt == "" {
		return o, faultclient.ErrInvalid
	}
	return o, nil
}

// stream is one attached terminal and how it ended.
type stream struct {
	Role        string `json:"role"`
	Index       int    `json:"index"`
	CallsOK     int    `json:"calls_ok"`
	SlowestMS   int64  `json:"slowest_call_ms"`
	CloseCode   int    `json:"close_code"`
	CloseReason string `json:"close_reason"`
	EndedAtMS   int64  `json:"ended_at_ms"`
	Error       string `json:"error,omitempty"`
	conn        *websocket.Conn
}

type terminalAPI struct {
	c             *faultclient.Client
	project, mach string
}

func (t terminalAPI) base() string {
	return "/v1/projects/" + t.project + "/machines/" + t.mach + "/terminals"
}

// open creates a terminal session, issues one control ticket and attaches.
func (t terminalAPI) open(ctx context.Context, key string) (*websocket.Conn, error) {
	var created struct {
		Terminal struct {
			ID string `json:"id"`
		} `json:"terminal"`
	}
	spec := map[string]any{"key": key, "open_spec": map[string]int{"rows": 24, "cols": 80, "idle_timeout_ms": 60000, "max_lifetime_ms": 600000}}
	if code, e := t.c.JSON("POST", t.base(), spec, 202, &created); e != nil || code != 202 || !faultclient.ID(created.Terminal.ID) {
		return nil, fmt.Errorf("terminal create answered %d", code)
	}
	path := t.base() + "/" + created.Terminal.ID
	var ticket struct {
		Ticket string `json:"ticket"`
	}
	if code, e := t.c.JSON("POST", path+"/tickets", map[string]string{"mode": "control"}, 201, &ticket); e != nil || code != 201 || ticket.Ticket == "" {
		return nil, fmt.Errorf("ticket answered %d", code)
	}
	dial, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ws, _, e := websocket.Dial(dial, "wss"+strings.TrimPrefix(t.c.Origin, "https")+path+"/attach",
		&websocket.DialOptions{HTTPClient: t.c.HTTP, HTTPHeader: t.c.Header(), Subprotocols: []string{protocol}})
	if e != nil {
		return nil, errors.New("attach refused before the upgrade")
	}
	ws.SetReadLimit(65536)
	if e = send(dial, ws, map[string]string{"ticket": ticket.Ticket}); e != nil {
		ws.CloseNow()
		return nil, errors.New("ticket not sent")
	}
	if _, e = recv(dial, ws); e != nil {
		ws.CloseNow()
		return nil, e
	}
	return ws, nil
}

func send(ctx context.Context, ws *websocket.Conn, v any) error {
	b, _ := json.Marshal(v)
	short, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return ws.Write(short, websocket.MessageText, b)
}

func recv(ctx context.Context, ws *websocket.Conn) (map[string]any, error) {
	short, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, b, e := ws.Read(short)
	if e != nil {
		return nil, e
	}
	var r map[string]any
	if json.Unmarshal(b, &r) != nil {
		return nil, errors.New("invalid terminal frame")
	}
	if _, leaked := r["writer_lease"]; leaked {
		return nil, errors.New("writer lease exposed")
	}
	return r, nil
}

// drive issues read calls until the deadline or the stream's close. pause is
// 0 for stress streams and a light interval for the observer.
func drive(ctx context.Context, s *stream, start time.Time, pause time.Duration) {
	cursor := float64(0)
	for ctx.Err() == nil {
		called := time.Now()
		if e := send(ctx, s.conn, map[string]any{"op": "read", "cursor": uint64(cursor), "max_bytes": 4096}); e != nil {
			s.end(ctx, e, start)
			return
		}
		r, e := recv(ctx, s.conn)
		if e != nil {
			s.end(ctx, e, start)
			return
		}
		if v, ok := r["next_offset"].(float64); ok && v >= cursor {
			cursor = v
		}
		s.CallsOK++
		s.SlowestMS = max(s.SlowestMS, time.Since(called).Milliseconds())
		if pause > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(pause):
			}
		}
	}
}

// end records how a stream ended: a typed close from the gateway, the end of
// the stress window (the window ctx is done; the library may report it as a
// closed connection rather than the context's error), or a failure: a
// transport error or a call that timed out on its own bound while the window
// was still open.
func (s *stream) end(ctx context.Context, e error, start time.Time) {
	s.EndedAtMS = time.Since(start).Milliseconds()
	var ce websocket.CloseError
	if errors.As(e, &ce) {
		s.CloseCode, s.CloseReason = int(ce.Code), ce.Reason
		return
	}
	if ctx.Err() != nil {
		s.EndedAtMS = 0
		return
	}
	s.Error = "transport"
	if errors.Is(e, context.DeadlineExceeded) {
		s.Error = "call_timeout"
	}
}

// verdict applies the S1 row: the stress project is held to its share of the
// node's call window, so its streams wait for each other and none closes, and
// every one still makes calls; the observer (another project) keeps working
// and stays open. A 4429 capacity close is the per-node bound of releases
// before BRW-81.
func verdict(stress []*stream, observer *stream) (string, int) {
	if observer.CloseCode != 0 || observer.Error != "" || observer.CallsOK == 0 {
		return "OBSERVER_AFFECTED", 3
	}
	capacity := 0
	for _, s := range stress {
		switch {
		case s.CloseCode == 4429 && s.CloseReason == "capacity":
			capacity++
		case s.CloseCode != 0 || s.Error != "":
			return "UNEXPECTED_CLOSE", 3
		case s.CallsOK == 0:
			return "STRESS_STARVED", 3
		}
	}
	if capacity > 0 {
		return "CAPACITY_CLOSE", 3
	}
	return "share_held", 0
}

func run(args []string, stdout io.Writer) int {
	o, e := parse(args)
	if e != nil {
		fmt.Fprintln(stdout, faultclient.ErrInvalid.Error())
		return 2
	}
	roots, e := faultclient.Roots(o.ca)
	stressSession, se := faultclient.LoadSession(o.stressState, o.origin)
	obsSession, oe := faultclient.LoadSession(o.obsState, o.origin)
	if e != nil || se != nil || oe != nil || stressSession.UserID == obsSession.UserID {
		fmt.Fprintln(stdout, faultclient.ErrInvalid.Error())
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), o.duration+90*time.Second)
	defer cancel()
	receipt := map[string]any{"client": "terminal-stress-client", "version": 1, "case": "S1", "run": o.scope.Run, "boot_id": o.scope.Boot,
		"project": o.stressProject, "machine": o.stressMachine, "observer_project": o.obsProject, "observer_machine": o.obsMachine,
		"streams": o.streams, "duration_s": int(o.duration / time.Second), "utc_start": time.Now().UTC().Format(time.RFC3339)}
	fail := func(stage string, err error) int {
		receipt["verdict"], receipt["failed_stage"], receipt["error"] = "setup_FAILED", stage, err.Error()
		faultclient.WriteReceipt(o.receipt, receipt)
		json.NewEncoder(stdout).Encode(receipt)
		return 4
	}
	obsAPI := terminalAPI{faultclient.NewClient(o.origin, roots, obsSession), o.obsProject, o.obsMachine}
	stressAPI := terminalAPI{faultclient.NewClient(o.origin, roots, stressSession), o.stressProject, o.stressMachine}
	observer := &stream{Role: "observer"}
	if observer.conn, e = obsAPI.open(ctx, o.scope.Run+"-s1-observer"); e != nil {
		return fail("observer_attach", e)
	}
	defer observer.conn.CloseNow()
	stress := make([]*stream, o.streams)
	for i := range stress {
		stress[i] = &stream{Role: "stress", Index: i}
		if stress[i].conn, e = stressAPI.open(ctx, fmt.Sprintf("%s-s1-%d", o.scope.Run, i)); e != nil {
			for _, s := range stress[:i] {
				s.conn.CloseNow()
			}
			return fail(fmt.Sprintf("stress_attach_%d", i), e)
		}
		defer stress[i].conn.CloseNow()
	}
	start := time.Now()
	window, stop := context.WithTimeout(ctx, o.duration)
	defer stop()
	var wg sync.WaitGroup
	wg.Add(1 + len(stress))
	go func() { defer wg.Done(); drive(window, observer, start, 200*time.Millisecond) }()
	for _, s := range stress {
		go func(s *stream) { defer wg.Done(); drive(window, s, start, 0) }(s)
	}
	wg.Wait()
	for _, s := range append([]*stream{observer}, stress...) {
		if s.CloseCode == 0 && s.Error == "" {
			s.conn.Close(websocket.StatusNormalClosure, "")
		}
	}
	v, code := verdict(stress, observer)
	receipt["observer"], receipt["stress"], receipt["verdict"] = observer, stress, v
	receipt["utc_end"] = time.Now().UTC().Format(time.RFC3339)
	if e = faultclient.WriteReceipt(o.receipt, receipt); e != nil {
		return fail("receipt", e)
	}
	json.NewEncoder(stdout).Encode(receipt)
	return code
}

func main() { os.Exit(run(os.Args[1:], os.Stdout)) }
