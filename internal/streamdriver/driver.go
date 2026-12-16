// Package streamdriver drives terminal, desktop and file browser streams
// against a control plane the way the dashboard does: it creates the
// session, issues a ticket, opens the WebSocket with the session cookie and
// sends the ticket as the first message. It then drives steady traffic,
// verifies every round trip (terminal echo, desktop framebuffer framing and
// coverage, file content digests), records per-step latency and records how
// each stream ended, using the gateway's typed close codes
// (docs/operator/stream-close-reasons.md).
//
// It is a load and fault tool (BRW-24): the soak harness runs it as its
// optional "stream" action, and a fault-matrix driver can run it to observe
// the close code a fault produces. It never logs or returns tickets, cookies
// or tokens: tickets stay inside internal/userclient, and every error and
// category it reports is a bounded token.
package streamdriver

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/guestpty"
	"github.com/shapehost/shapebox/internal/userclient"
)

// Kind is a browser stream type.
type Kind string

const (
	Terminal Kind = "terminal"
	Desktop  Kind = "desktop"
	File     Kind = "file"
)

// Kinds lists every kind, in documentation order.
var Kinds = []Kind{Terminal, Desktop, File}

// Bounds of a Spec.
const (
	// MaxTerminalSession keeps a terminal session inside the PTY's one-hour
	// maximum lifetime (guestpty.MaxLifetimeMS) with margin for close.
	MaxTerminalSession = 55 * time.Minute
	// MaxDesktopSession keeps a desktop session inside the control plane's
	// 30-minute absolute desktop session lifetime with setup margin.
	MaxDesktopSession = 25 * time.Minute
	// MaxTransfers bounds the file kind's transfers per session. A project
	// retains at most 1,024 file transfer rows, released ones included.
	MaxTransfers = 512
	// MaxInterval stays well below the gateways' 60 s idle close.
	MaxInterval = 30 * time.Second
	// MaxPayloadBytes bounds the file kind's payload (one file per session
	// stays in the guest workspace until the machine is deleted).
	MaxPayloadBytes = 8 << 20
	// MaxRegion is the largest square desktop region requested per step.
	MaxRegion = 256
)

// Client is the subset of internal/userclient the driver uses.
// *userclient.Client implements it; the soak harness wraps it with its lock.
type Client interface {
	CreateTerminal(ctx context.Context, project, machine, key string, spec guestpty.OpenSpec) (string, error)
	AttachTerminal(ctx context.Context, project, machine, id string) (*websocket.Conn, error)
	CreateDesktop(ctx context.Context, project, machine, key, mode, orientation string) (json.RawMessage, error)
	OpenDesktopStream(ctx context.Context, project, machine, id string) (*websocket.Conn, error)
	RevokeDesktop(ctx context.Context, project, machine, id string) (json.RawMessage, error)
	CreateFileTransfer(ctx context.Context, request, project, machine string, in userclient.FileTransferInput) (userclient.FileTransfer, error)
	PinFileTransfer(request, project, machine string, t userclient.FileTransfer) error
	FileTransferAction(ctx context.Context, project, machine, id, action string) (userclient.FileTransfer, error)
	AttachFileTransfer(ctx context.Context, project, machine string, t userclient.FileTransfer) (*websocket.Conn, error)
}

var _ Client = (*userclient.Client)(nil)

// Spec is one stream session to drive.
type Spec struct {
	Kind             Kind
	Project, Machine string
	// Duration is how long steady traffic runs before the driver ends the
	// session. Steps continue until it passes.
	Duration time.Duration
	// Interval is the pause between steps (default 1 s).
	Interval time.Duration
	// StepTimeout bounds one step: an echo, an update or a transfer
	// (default 15 s, the dashboard terminal's response bound).
	StepTimeout time.Duration
	// PayloadBytes is the file kind's payload size (default 64 KiB).
	PayloadBytes int
	// MaxTransfers is the file kind's transfer count per session, the
	// upload included (default 32, 2..512). Downloads are paced so that a
	// session spreads them over Duration.
	MaxTransfers int
	// Region is the desktop kind's requested square side in pixels
	// (default 64, clipped to the framebuffer).
	Region int
	// DesktopMode is "view" (default) or "control"; control also sends a
	// pointer event each step.
	DesktopMode string
}

// Validate checks a Spec and fills defaults in place.
func (s *Spec) Validate() error {
	switch s.Kind {
	case Terminal, Desktop, File:
	default:
		return errors.New("stream kind must be terminal, desktop or file")
	}
	if s.Project == "" || s.Machine == "" {
		return errors.New("stream project and machine required")
	}
	if s.Interval == 0 {
		s.Interval = time.Second
	}
	if s.StepTimeout == 0 {
		s.StepTimeout = 15 * time.Second
	}
	if s.PayloadBytes == 0 {
		s.PayloadBytes = 64 << 10
	}
	if s.MaxTransfers == 0 {
		s.MaxTransfers = 32
	}
	if s.Region == 0 {
		s.Region = 64
	}
	if s.DesktopMode == "" {
		s.DesktopMode = "view"
	}
	if s.Duration <= 0 || (s.Kind == Terminal && s.Duration > MaxTerminalSession) || (s.Kind == Desktop && s.Duration > MaxDesktopSession) {
		return errors.New("stream duration must be positive (terminal at most 55m, desktop at most 25m)")
	}
	if s.MaxTransfers < 2 || s.MaxTransfers > MaxTransfers {
		return errors.New("stream max transfers 2..512 required")
	}
	if s.Interval < 0 || s.Interval > MaxInterval || s.StepTimeout < time.Second || s.StepTimeout > 5*time.Minute {
		return errors.New("stream interval 0..30s and step timeout 1s..5m required")
	}
	if s.PayloadBytes < 1 || s.PayloadBytes > MaxPayloadBytes || s.Region < 1 || s.Region > MaxRegion {
		return errors.New("stream payload 1..8MiB and region 1..256 required")
	}
	if s.DesktopMode != "view" && s.DesktopMode != "control" {
		return errors.New("desktop mode must be view or control")
	}
	return nil
}

// Result is one driven session. Error is empty when every step verified and
// the session ended the expected way; otherwise it is a bounded category
// (see Close.Category for stream ends, plus "integrity", "timeout",
// "protocol", "resuming", "session_ended_early", "revoke_failed", "release_failed",
// "timeout", "canceled", "api_<code>" and "transport").
type Result struct {
	Kind              Kind      `json:"kind"`
	Started           time.Time `json:"started"`
	Seconds           float64   `json:"seconds"`
	Streams           int       `json:"streams"`
	Steps             int       `json:"steps"`
	Bytes             int64     `json:"bytes"`
	IntegrityFailures int       `json:"integrity_failures"`
	Latency           Histogram `json:"latency"`
	// Close is how the last stream ended; Closes counts every stream's end
	// by category (a file session opens one stream per transfer).
	Close  Close          `json:"close"`
	Closes map[string]int `json:"closes,omitempty"`
	Error  string         `json:"error,omitempty"`
}

func (r *Result) closed(c Close) {
	r.Close = c
	if r.Closes == nil {
		r.Closes = map[string]int{}
	}
	r.Closes[c.Category]++
}

// Bounds are the upper bounds, in seconds, of the latency histogram buckets;
// a final bucket counts everything above the last bound.
var Bounds = []float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30}

// Histogram is a mergeable fixed-bucket latency histogram.
type Histogram struct {
	Counts []int64 `json:"counts"`
	Sum    float64 `json:"sum"`
	Max    float64 `json:"max"`
}

// Observe adds one latency in seconds.
func (h *Histogram) Observe(seconds float64) {
	if len(h.Counts) != len(Bounds)+1 {
		h.Counts = make([]int64, len(Bounds)+1)
	}
	i := 0
	for i < len(Bounds) && seconds > Bounds[i] {
		i++
	}
	h.Counts[i]++
	h.Sum += seconds
	if seconds > h.Max {
		h.Max = seconds
	}
}

// Merge adds o into h.
func (h *Histogram) Merge(o Histogram) {
	if len(o.Counts) != len(Bounds)+1 {
		return
	}
	if len(h.Counts) != len(Bounds)+1 {
		h.Counts = make([]int64, len(Bounds)+1)
	}
	for i, c := range o.Counts {
		h.Counts[i] += c
	}
	h.Sum += o.Sum
	if o.Max > h.Max {
		h.Max = o.Max
	}
}

// Count is the number of observations.
func (h Histogram) Count() int64 {
	var n int64
	for _, c := range h.Counts {
		n += c
	}
	return n
}

// Quantile returns the upper bound of the bucket that holds quantile q
// (the maximum for the last bucket), or NaN when empty.
func (h Histogram) Quantile(q float64) float64 {
	n := h.Count()
	if n == 0 {
		return math.NaN()
	}
	rank := int64(math.Ceil(q * float64(n)))
	if rank < 1 {
		rank = 1
	}
	var seen int64
	for i, c := range h.Counts {
		seen += c
		if seen >= rank {
			if i < len(Bounds) {
				return math.Min(Bounds[i], h.Max)
			}
			return h.Max
		}
	}
	return h.Max
}

// Errors the drivers classify.
var (
	errIntegrity = errors.New("integrity")
	errProtocol  = errors.New("protocol")
	errEnded     = errors.New("session_ended_early")
	errRevoke    = errors.New("revoke_failed")
	// errRelease is a verified download whose guest staging release failed.
	errRelease = errors.New("release_failed")
)

// category reduces an error to a bounded token and records a stream close.
func (r *Result) fail(err error) {
	if err == nil {
		return
	}
	if c, ok := ReadClose(err); ok {
		r.closed(c)
		r.Error = c.Category
		return
	}
	var api *userclient.APIError
	switch {
	case errors.As(err, &api):
		r.Error = "api_" + api.Code
	case errors.Is(err, errIntegrity):
		r.Error = "integrity"
	case errors.Is(err, errProtocol):
		r.Error = "protocol"
	case errors.Is(err, errEnded):
		r.Error = "session_ended_early"
	case errors.Is(err, errRevoke):
		r.Error = "revoke_failed"
	case errors.Is(err, errRelease):
		r.Error = "release_failed"
	case errors.Is(err, userclient.ErrResuming):
		r.Error = "resuming"
	case errors.Is(err, context.DeadlineExceeded):
		r.Error = "timeout"
	case errors.Is(err, context.Canceled):
		r.Error = "canceled"
	default:
		r.Error = "transport"
	}
}

// Run drives one session to completion and returns its result. It never
// returns tickets or server-provided text.
func Run(ctx context.Context, c Client, spec Spec) Result {
	r := Result{Kind: spec.Kind, Started: time.Now().UTC()}
	if err := spec.Validate(); err != nil {
		r.Error = "invalid_spec"
		return r
	}
	start := time.Now()
	var err error
	switch spec.Kind {
	case Terminal:
		err = runTerminal(ctx, c, spec, &r)
	case Desktop:
		err = runDesktop(ctx, c, spec, &r)
	case File:
		err = runFile(ctx, c, spec, &r)
	}
	r.fail(err)
	if r.Error == "transport" && ctx.Err() != nil {
		// userclient reports a request the caller's context cut short as a
		// transport failure; the context says why.
		r.Error = "canceled"
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			r.Error = "timeout"
		}
	}
	r.Seconds = time.Since(start).Seconds()
	return r
}

// sleep waits d or until ctx ends.
func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func token(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}
