package streamdriver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/guestpty"
	"github.com/shapehost/shapebox/internal/userclient"
)

// terminalFrame is the browser frame grammar (internal/httpapi/terminal.go).
type terminalFrame struct {
	Op       string `json:"op"`
	Cursor   uint64 `json:"cursor,omitempty"`
	MaxBytes int    `json:"max_bytes,omitempty"`
	Sequence uint64 `json:"sequence,omitempty"`
	Data     []byte `json:"data,omitempty"`
}

// maxRead is the dashboard's read size (terminal_controller.js MAX_READ).
const maxRead = 16384

// emptyReadPause is the dashboard's pause after an empty read.
var emptyReadPause = 100 * time.Millisecond

// terminalSpec sizes the PTY so one echoed token never wraps, and keeps the
// session's lifetime just above the driven duration.
func terminalSpec(d time.Duration) guestpty.OpenSpec {
	life := d + 3*time.Minute
	if life > time.Duration(guestpty.MaxLifetimeMS)*time.Millisecond {
		life = time.Duration(guestpty.MaxLifetimeMS) * time.Millisecond
	}
	idle := 5 * time.Minute
	if idle > life {
		idle = life
	}
	return guestpty.OpenSpec{Rows: 24, Cols: 200, IdleTimeoutMS: int(idle / time.Millisecond), MaxLifetimeMS: int(life / time.Millisecond)}
}

type terminalSession struct {
	ws      *websocket.Conn
	id      string
	epoch   string
	seq     uint64
	cursor  uint64
	timeout time.Duration
	r       *Result
}

func (t *terminalSession) exchange(ctx context.Context, f terminalFrame) (guestpty.Result, error) {
	var r guestpty.Result
	ctx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()
	b, _ := json.Marshal(f)
	if err := t.ws.Write(ctx, websocket.MessageText, b); err != nil {
		return r, err
	}
	return t.read(ctx)
}

func (t *terminalSession) read(ctx context.Context) (guestpty.Result, error) {
	var r guestpty.Result
	kind, b, err := t.ws.Read(ctx)
	if err != nil {
		return r, err
	}
	if kind != websocket.MessageText || json.Unmarshal(b, &r) != nil {
		return r, errProtocol
	}
	if r.Version != 1 || r.SessionID != t.id || r.AgentEpoch == "" || r.WriterLease != "" {
		return r, errProtocol
	}
	if t.epoch != "" && r.AgentEpoch != t.epoch {
		// The guest agent restarted: the shell and its output are gone.
		t.r.IntegrityFailures++
		return r, errIntegrity
	}
	switch r.Status {
	case "running", "gap":
	case "closed", "exited":
		if r.Status == "closed" && !r.Closed {
			return r, errProtocol
		}
	default:
		// unknown or rejected: the outcome cannot be verified.
		return r, errProtocol
	}
	return r, nil
}

func runTerminal(ctx context.Context, c Client, spec Spec, r *Result) error {
	key, err := userclient.NewStreamKey()
	if err != nil {
		return err
	}
	id, err := c.CreateTerminal(ctx, spec.Project, spec.Machine, key, terminalSpec(spec.Duration))
	var api *userclient.APIError
	if err != nil && !errors.As(err, &api) && !errors.Is(err, userclient.ErrResuming) && ctx.Err() == nil {
		// A lost reply: repeat the same key once, as the dashboard's
		// explicit retry does.
		id, err = c.CreateTerminal(ctx, spec.Project, spec.Machine, key, terminalSpec(spec.Duration))
	}
	if err != nil {
		return err
	}
	ws, err := c.AttachTerminal(ctx, spec.Project, spec.Machine, id)
	if err != nil {
		return err
	}
	r.Streams++
	defer ws.CloseNow()
	ws.SetReadLimit(64 << 10)
	t := &terminalSession{ws: ws, id: id, timeout: spec.StepTimeout, r: r}
	first, cancel := context.WithTimeout(ctx, spec.StepTimeout)
	open, err := t.read(first)
	cancel()
	if err != nil {
		return err
	}
	if open.Status != "running" {
		return errEnded
	}
	if open.NextSequence < 1 || len(open.Data) != 0 {
		return errProtocol
	}
	t.epoch, t.seq = open.AgentEpoch, open.NextSequence
	deadline := time.Now().Add(spec.Duration)
	for {
		if err = terminalStep(ctx, t, r); err != nil {
			return err
		}
		if !time.Now().Before(deadline) {
			break
		}
		if err = sleep(ctx, spec.Interval); err != nil {
			break
		}
	}
	// End the session explicitly, as the dashboard's close does, even when
	// the caller's context ended between steps.
	end, cancel := context.WithTimeout(context.WithoutCancel(ctx), spec.StepTimeout)
	defer cancel()
	res, cerr := t.exchange(end, terminalFrame{Op: "close"})
	if cerr != nil {
		return cerr
	}
	if res.Status != "closed" || !res.Closed || len(res.Data) != 0 {
		return errProtocol
	}
	_, _, cerr = ws.Read(end)
	got, ok := ReadClose(cerr)
	if !ok {
		return cerr
	}
	if got.Category != "session_ended" {
		return cerr
	}
	r.closed(got)
	return err
}

// terminalStep types a random token and waits for the PTY to echo it.
func terminalStep(ctx context.Context, t *terminalSession, r *Result) error {
	tok := token(16)
	input := []byte(": " + tok + "\r")
	start := time.Now()
	ack, err := t.exchange(ctx, terminalFrame{Op: "input", Sequence: t.seq, Data: input})
	if err != nil {
		return err
	}
	if ack.Status != "running" || ack.NextSequence != t.seq+1 || len(ack.Data) != 0 {
		r.IntegrityFailures++
		return errIntegrity
	}
	t.seq++
	// window keeps enough trailing output to find a token split across reads.
	var window []byte
	stepCtx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()
	// Acknowledged input must echo within the same budget whether
	// the deadline interrupts an exchange or the pause between polls.
	echoError := func(err error) error {
		if !errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		r.IntegrityFailures++
		return errIntegrity
	}
	for {
		res, err := t.exchange(stepCtx, terminalFrame{Op: "read", Cursor: t.cursor, MaxBytes: maxRead})
		if err != nil {
			return echoError(err)
		}
		// A gap (output the driver has not read was discarded, so the echo
		// may be lost) has a first offset beyond the cursor.
		if res.FirstOffset > t.cursor || res.NextOffset != t.cursor+uint64(len(res.Data)) {
			r.IntegrityFailures++
			return errIntegrity
		}
		t.cursor = res.NextOffset
		window = append(window, res.Data...)
		if bytes.Contains(window, []byte(tok)) {
			r.Latency.Observe(time.Since(start).Seconds())
			r.Steps++
			r.Bytes += int64(len(input))
			return nil
		}
		if len(window) > 2*len(input) {
			window = window[len(window)-2*len(input):]
		}
		if len(res.Data) == 0 {
			if res.Status != "running" {
				return errEnded
			}
			if err = sleep(stepCtx, emptyReadPause); err != nil {
				return echoError(err)
			}
		}
	}
}
