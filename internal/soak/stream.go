package soak

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ccycv/agents-cloud/internal/guestpty"
	"github.com/ccycv/agents-cloud/internal/streamdriver"
	"github.com/ccycv/agents-cloud/internal/userclient"
	"github.com/coder/websocket"
)

// StreamConfig configures the optional "stream" action (BRW-24): a browser
// stream session driven by internal/streamdriver against a running machine.
// Each pick takes the next kind in Kinds, round robin.
type StreamConfig struct {
	// Kinds lists terminal, desktop and/or file; default all three.
	Kinds []string `json:"kinds,omitempty"`
	// SessionDuration is how long one session drives steady traffic
	// (default 5m; terminal at most 55m).
	SessionDuration Duration `json:"session_duration"`
	// Interval is the pause between steps (default 1s, at most 30s).
	Interval Duration `json:"interval"`
	// StepTimeout bounds one echo, update or transfer (default 15s).
	StepTimeout Duration `json:"step_timeout"`
	// PayloadBytes is the file payload (default 64 KiB, at most 8 MiB).
	PayloadBytes int `json:"payload_bytes,omitempty"`
	// Region is the desktop region side in pixels (default 64, at most 256).
	Region int `json:"region,omitempty"`
	// DesktopMode is view (default) or control.
	DesktopMode string `json:"desktop_mode,omitempty"`
}

// spec returns the driver spec for kind against machine.
func (s StreamConfig) spec(project, machine string, kind streamdriver.Kind) streamdriver.Spec {
	return streamdriver.Spec{Kind: kind, Project: project, Machine: machine, Duration: s.SessionDuration.Duration, Interval: s.Interval.Duration, StepTimeout: s.StepTimeout.Duration, PayloadBytes: s.PayloadBytes, Region: s.Region, DesktopMode: s.DesktopMode}
}

// validate fills defaults and checks every configured kind's spec, and that
// one session fits inside the action timeout.
func (s *StreamConfig) validate(project string, actionTimeout time.Duration) error {
	if len(s.Kinds) == 0 {
		for _, k := range streamdriver.Kinds {
			s.Kinds = append(s.Kinds, string(k))
		}
	}
	defaultDuration(&s.SessionDuration, 5*time.Minute)
	defaultDuration(&s.Interval, time.Second)
	defaultDuration(&s.StepTimeout, 15*time.Second)
	seen := map[string]bool{}
	for _, k := range s.Kinds {
		if seen[k] {
			return errors.New("stream.kinds must be unique")
		}
		seen[k] = true
		sp := s.spec(project, "machine", streamdriver.Kind(k))
		if err := sp.Validate(); err != nil {
			return fmt.Errorf("stream: %w", err)
		}
	}
	if actionTimeout < s.SessionDuration.Duration+3*s.StepTimeout.Duration {
		return errors.New("action_timeout must exceed stream.session_duration plus three step timeouts")
	}
	return nil
}

// StreamAPI is implemented by an API that can drive browser stream
// sessions. The runner type-asserts it; an API without it fails every
// stream action as "stream_unsupported".
type StreamAPI interface {
	Stream(ctx context.Context, spec streamdriver.Spec) streamdriver.Result
}

// streamFailure carries a stream result's bounded category as an error.
type streamFailure string

func (e streamFailure) Error() string { return string(e) }

// StreamRecord is one stream session in streams.jsonl. Machine is the
// harness-local label.
type StreamRecord struct {
	Time    time.Time `json:"t"`
	Phase   string    `json:"phase"`
	Worker  int       `json:"worker"`
	Machine string    `json:"machine,omitempty"`
	streamdriver.Result
}

// StreamsFile records stream sessions; it exists only when one ran.
const StreamsFile = "streams.jsonl"

// Stream appends one stream session, creating streams.jsonl on first use.
func (r *Recorder) Stream(s StreamRecord) error {
	r.mu.Lock()
	if r.streams == nil {
		f, err := os.OpenFile(filepath.Join(r.dir, StreamsFile), os.O_WRONLY|os.O_CREATE|os.O_EXCL|os.O_APPEND, 0o600)
		if err != nil {
			r.mu.Unlock()
			return err
		}
		r.streams = f
	}
	r.mu.Unlock()
	return r.write(r.streams, s)
}

// ReadStreams loads streams.jsonl; a run without stream sessions has none.
func ReadStreams(dir string) ([]StreamRecord, error) {
	var out []StreamRecord
	err := readLines(filepath.Join(dir, StreamsFile), func(b []byte) error {
		var s StreamRecord
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		out = append(out, s)
		return nil
	})
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return out, err
}

// streamKind returns the kind for the n-th stream pick.
func (r *Runner) streamKind() streamdriver.Kind {
	kinds := r.Cfg.Stream.Kinds
	n := r.streamSeq.Add(1) - 1
	return streamdriver.Kind(kinds[int(n%int64(len(kinds)))])
}

// stream runs one stream session against a claimed running machine.
func (r *Runner) stream(ctx context.Context, w int, m *fleetMachine) {
	kind := r.streamKind()
	start := time.Now()
	api, ok := r.API.(StreamAPI)
	res := streamdriver.Result{Kind: kind, Started: start.UTC(), Error: "stream_unsupported"}
	if ok {
		res = api.Stream(ctx, r.Cfg.Stream.spec(r.Cfg.Project, m.id, kind))
	}
	rec := StreamRecord{Time: time.Now().UTC(), Phase: r.currentPhase(), Worker: w, Machine: m.label, Result: res}
	r.Rec.Stream(rec)
	var err error
	if res.Error != "" {
		err = streamFailure(res.Error)
	}
	r.record(w, "stream_"+string(kind), m, "", start, err)
}

// Stream drives one session with the soak user's client. Control-plane
// calls take the client lock one at a time; the WebSocket itself runs
// outside it, so a long session never blocks other workers.
func (a *UserAPI) Stream(ctx context.Context, spec streamdriver.Spec) streamdriver.Result {
	return streamdriver.Run(ctx, lockedClient{a}, spec)
}

// lockedClient serializes the driver's control-plane calls on the shared
// userclient, re-logging in on "login required" like the other calls.
type lockedClient struct{ a *UserAPI }

func (l lockedClient) call(ctx context.Context, persists bool, fn func(c *userclient.Client) error) error {
	a := l.a
	a.mu.Lock()
	defer a.mu.Unlock()
	if persists {
		// A file transfer admission writes one request file, like a mutation.
		if a.requests >= requestsPerState {
			if err := a.rotateLocked(ctx); err != nil {
				return err
			}
		}
		a.requests++
	}
	err := fn(a.client)
	if err != nil && strings.Contains(err.Error(), "login required") {
		if rerr := a.rotateLocked(ctx); rerr != nil {
			return rerr
		}
		err = fn(a.client)
	}
	return err
}

func (l lockedClient) CreateTerminal(ctx context.Context, project, machine, key string, spec guestpty.OpenSpec) (id string, err error) {
	err = l.call(ctx, false, func(c *userclient.Client) (e error) {
		id, e = c.CreateTerminal(ctx, project, machine, key, spec)
		return
	})
	return
}

func (l lockedClient) AttachTerminal(ctx context.Context, project, machine, id string) (ws *websocket.Conn, err error) {
	err = l.call(ctx, false, func(c *userclient.Client) (e error) { ws, e = c.AttachTerminal(ctx, project, machine, id); return })
	return
}

func (l lockedClient) CreateDesktop(ctx context.Context, project, machine, key, mode, orientation string) (raw json.RawMessage, err error) {
	err = l.call(ctx, false, func(c *userclient.Client) (e error) {
		raw, e = c.CreateDesktop(ctx, project, machine, key, mode, orientation)
		return
	})
	return
}

func (l lockedClient) OpenDesktopStream(ctx context.Context, project, machine, id string) (ws *websocket.Conn, err error) {
	err = l.call(ctx, false, func(c *userclient.Client) (e error) { ws, e = c.OpenDesktopStream(ctx, project, machine, id); return })
	return
}

func (l lockedClient) RevokeDesktop(ctx context.Context, project, machine, id string) (raw json.RawMessage, err error) {
	err = l.call(ctx, false, func(c *userclient.Client) (e error) { raw, e = c.RevokeDesktop(ctx, project, machine, id); return })
	return
}

func (l lockedClient) CreateFileTransfer(ctx context.Context, request, project, machine string, in userclient.FileTransferInput) (t userclient.FileTransfer, err error) {
	err = l.call(ctx, true, func(c *userclient.Client) (e error) {
		t, e = c.CreateFileTransfer(ctx, request, project, machine, in)
		return
	})
	return
}

func (l lockedClient) FileTransferAction(ctx context.Context, project, machine, id, action string) (t userclient.FileTransfer, err error) {
	err = l.call(ctx, false, func(c *userclient.Client) (e error) {
		t, e = c.FileTransferAction(ctx, project, machine, id, action)
		return
	})
	return
}

func (l lockedClient) AttachFileTransfer(ctx context.Context, project, machine string, t userclient.FileTransfer) (ws *websocket.Conn, err error) {
	err = l.call(ctx, false, func(c *userclient.Client) (e error) { ws, e = c.AttachFileTransfer(ctx, project, machine, t); return })
	return
}

var _ streamdriver.Client = lockedClient{}

// StreamStats summarises the stream sessions of one kind. Latency
// quantiles are bucket upper bounds of the merged per-step histograms.
type StreamStats struct {
	Kind              string         `json:"kind"`
	Sessions          int            `json:"sessions"`
	Failures          int            `json:"failures"`
	Streams           int            `json:"streams"`
	Steps             int            `json:"steps"`
	Bytes             int64          `json:"bytes"`
	IntegrityFailures int            `json:"integrity_failures"`
	SessionSeconds    float64        `json:"session_seconds"`
	P50               float64        `json:"p50_seconds"`
	P90               float64        `json:"p90_seconds"`
	P99               float64        `json:"p99_seconds"`
	Max               float64        `json:"max_seconds"`
	Closes            map[string]int `json:"closes,omitempty"`
	Errors            map[string]int `json:"errors,omitempty"`
}

func finite(v float64) float64 {
	if math.IsNaN(v) {
		return 0
	}
	return v
}

func streamStats(records []StreamRecord) []StreamStats {
	by := map[string]*StreamStats{}
	hist := map[string]*streamdriver.Histogram{}
	for _, s := range records {
		k := string(s.Kind)
		st := by[k]
		if st == nil {
			st = &StreamStats{Kind: k}
			by[k], hist[k] = st, &streamdriver.Histogram{}
		}
		st.Sessions++
		st.Streams += s.Streams
		st.Steps += s.Steps
		st.Bytes += s.Bytes
		st.IntegrityFailures += s.IntegrityFailures
		st.SessionSeconds += s.Seconds
		hist[k].Merge(s.Latency)
		for c, n := range s.Closes {
			if st.Closes == nil {
				st.Closes = map[string]int{}
			}
			st.Closes[c] += n
		}
		if s.Error != "" {
			st.Failures++
			if st.Errors == nil {
				st.Errors = map[string]int{}
			}
			st.Errors[s.Error]++
		}
	}
	var out []StreamStats
	for k, st := range by {
		h := hist[k]
		st.P50, st.P90, st.P99, st.Max = finite(h.Quantile(0.5)), finite(h.Quantile(0.9)), finite(h.Quantile(0.99)), h.Max
		out = append(out, *st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Kind < out[j].Kind })
	return out
}

// addStreams adds the stream section and its checks, then re-derives Pass.
// Stream failures already count in action_failure_ratio through their
// events; stream_integrity fails on any verification failure, and
// stream_sessions fails when the mix asked for streams but none ran.
func addStreams(rep *Report, info RunInfo, records []StreamRecord) {
	rep.Streams = streamStats(records)
	if len(records) == 0 && info.Mix.Stream == 0 {
		return
	}
	integrity := 0
	for _, s := range rep.Streams {
		integrity += s.IntegrityFailures
	}
	rep.Checks = append(rep.Checks,
		Check{Name: "stream_sessions", Status: statusOf(len(records) > 0), Final: float64(len(records)), Limit: "> 0 when mix.stream > 0"},
		Check{Name: "stream_integrity", Status: statusOf(integrity == 0), Final: float64(integrity), Limit: "0 echo, framebuffer or content mismatches"})
	rep.Pass = true
	for _, c := range rep.Checks {
		if c.Status == "fail" {
			rep.Pass = false
		}
	}
}

func streamMarkdown(b *strings.Builder, r Report) {
	if len(r.Streams) == 0 {
		return
	}
	b.WriteString("\n## Browser streams (client-observed, per step)\n\n| Kind | Sessions | Failures | Streams | Steps | Bytes | Integrity failures | p50 s | p90 s | p99 s | max s | Closes | Errors |\n| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for _, s := range r.Streams {
		fmt.Fprintf(b, "| %s | %d | %d | %d | %d | %d | %d | %s | %s | %s | %s | %v | %v |\n", s.Kind, s.Sessions, s.Failures, s.Streams, s.Steps, s.Bytes, s.IntegrityFailures, f3(s.P50), f3(s.P90), f3(s.P99), f3(s.Max), s.Closes, s.Errors)
	}
}
