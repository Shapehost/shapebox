package soak

import (
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/guestpty"
	"github.com/shapehost/shapebox/internal/streamdriver"
	"github.com/shapehost/shapebox/internal/userclient"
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
	// MaxTransfers caps one file session's transfers (default 32, 2..512).
	MaxTransfers int `json:"max_transfers,omitempty"`
	// RowBudget caps, per kind, the control-plane rows the run may create:
	// terminal and desktop sessions count one, a file session reserves
	// max_transfers. A project retains at most 1,024 rows of each kind,
	// closed ones included, so the default is 900 and the maximum 1,024.
	// A kind whose next session would exceed it is no longer picked.
	RowBudget int `json:"row_budget,omitempty"`
}

// rows is the number of retained rows one session of kind may create.
func (s StreamConfig) rows(kind streamdriver.Kind) int64 {
	if kind == streamdriver.File {
		return int64(s.MaxTransfers)
	}
	return 1
}

// spec returns the driver spec for kind against machine.
func (s StreamConfig) spec(project, machine string, kind streamdriver.Kind) streamdriver.Spec {
	return streamdriver.Spec{Kind: kind, Project: project, Machine: machine, Duration: s.SessionDuration.Duration, Interval: s.Interval.Duration, StepTimeout: s.StepTimeout.Duration, PayloadBytes: s.PayloadBytes, Region: s.Region, DesktopMode: s.DesktopMode, MaxTransfers: s.MaxTransfers}
}

// Replay uses only the recorded kinds, without filling runtime defaults.
func (s *StreamConfig) validateKinds() error {
	if s == nil {
		return nil
	}
	for i, k := range s.Kinds {
		if !slices.Contains(streamdriver.Kinds, streamdriver.Kind(k)) {
			return errors.New("unsupported stream kind")
		}
		if slices.Contains(s.Kinds[:i], k) {
			return errors.New("stream.kinds must be unique")
		}
	}
	return nil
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
	if s.MaxTransfers == 0 {
		s.MaxTransfers = 32
	}
	if s.RowBudget == 0 {
		s.RowBudget = 900
	}
	if s.RowBudget < 1 || s.RowBudget > 1024 || int(s.rows(streamdriver.File)) > s.RowBudget {
		return errors.New("stream.row_budget must be 1..1024 and hold one file session")
	}
	if err := s.validateKinds(); err != nil {
		return err
	}
	for _, k := range s.Kinds {
		sp := s.spec(project, "machine", streamdriver.Kind(k))
		if err := sp.Validate(); err != nil {
			return fmt.Errorf("stream: %w", err)
		}
	}
	// Standalone login lifetime (internal/auth/auth.go). Compare before
	// adding timeouts, including for large but parseable file durations.
	if s.SessionDuration.Duration >= 12*time.Hour-streamLoginMargin {
		return errors.New("stream duration and login margin must fit inside 12 hours")
	}
	if actionTimeout < s.SessionDuration.Duration+3*s.StepTimeout.Duration {
		return errors.New("action_timeout must cover stream.session_duration plus three step timeouts")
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
	return r.write(r.streams, s, &r.streamDigest)
}

// ReadStreams loads streams.jsonl; a run without stream sessions has none.
func ReadStreams(dir string, manifests ...RecordManifest) ([]StreamRecord, error) {
	var out []StreamRecord
	err := readLines(filepath.Join(dir, StreamsFile), manifests, func(b []byte) error {
		var row struct {
			StreamRecord
			IntegrityFailures *int `json:"integrity_failures"`
			Latency           struct {
				Counts []*int64 `json:"counts"`
				Sum    *float64 `json:"sum"`
				Max    *float64 `json:"max"`
			} `json:"latency"`
		}
		if err := jsonv2.Unmarshal(b, &row, recordNumbers); err != nil {
			return err
		}
		if row.IntegrityFailures == nil || *row.IntegrityFailures < 0 {
			return errors.New("missing or invalid stream integrity count")
		}
		// Recorder emits both values even for zero-duration steps. A
		// missing maximum would cap the reported quantile at zero.
		h := row.Latency
		if h.Sum == nil || h.Max == nil {
			return errors.New("missing stream latency measurement")
		}
		row.StreamRecord.Latency = streamdriver.Histogram{Sum: *h.Sum, Max: *h.Max}
		for _, n := range h.Counts {
			if n == nil {
				return errors.New("null stream latency bucket")
			}
			row.StreamRecord.Latency.Counts = append(row.StreamRecord.Latency.Counts, *n)
		}
		row.StreamRecord.IntegrityFailures = *row.IntegrityFailures
		out = append(out, row.StreamRecord)
		return nil
	})
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return out, err
}

// streamKind takes the next kind in turn whose row budget still holds one
// session, and reserves that session's rows. ok is false when no kind does.
func (r *Runner) streamKind() (kind streamdriver.Kind, ok bool) {
	kinds := r.Cfg.Stream.Kinds
	n := r.streamSeq.Add(1) - 1
	r.streamMu.Lock()
	defer r.streamMu.Unlock()
	if r.streamRows == nil {
		r.streamRows = map[streamdriver.Kind]int64{}
	}
	for i := range kinds {
		k := streamdriver.Kind(kinds[(int(n)+i)%len(kinds)])
		need := r.Cfg.Stream.rows(k)
		if r.streamRows[k]+need <= int64(r.Cfg.Stream.RowBudget) {
			r.streamRows[k] += need
			return k, true
		}
	}
	return "", false
}

// stream runs one stream session against a claimed running machine.
func (r *Runner) stream(ctx context.Context, w int, m *fleetMachine, kind streamdriver.Kind) {
	start := time.Now()
	api, ok := r.API.(StreamAPI)
	res := streamdriver.Result{Kind: kind, Started: start.UTC(), Error: "stream_unsupported"}
	if ok {
		res = api.Stream(ctx, r.Cfg.Stream.spec(r.Cfg.Project, m.id, kind))
	}
	rec := StreamRecord{Time: time.Now().UTC(), Phase: r.currentPhase(), Worker: w, Machine: m.label, Result: res}
	r.recorded(r.Rec.Stream(rec))
	var err error
	if res.Error != "" {
		err = streamFailure(res.Error)
	}
	r.record(w, "stream_"+string(kind), m, "", start, err)
}

// Stream drives one session with the soak user's client. The session keeps
// the client (and so the login) it started with for its whole lifecycle,
// cleanup included, even if other workers rotate the shared client
// meanwhile. Control-plane calls take the client lock one at a time; the
// WebSocket itself runs outside it, so a long session never blocks others.
func (a *UserAPI) Stream(ctx context.Context, spec streamdriver.Spec) streamdriver.Result {
	if err := spec.Validate(); err != nil {
		return streamdriver.Result{Kind: spec.Kind, Started: time.Now().UTC(), Error: "invalid_spec"}
	}
	slots := 0
	if spec.Kind == streamdriver.File {
		slots = spec.MaxTransfers
	}
	l, err := a.pin(ctx, spec.Duration+streamLoginMargin, slots)
	if err != nil {
		return streamdriver.Result{Kind: spec.Kind, Started: time.Now().UTC(), Error: "login_failed"}
	}
	defer l.unpin()
	return streamdriver.Run(ctx, l, spec)
}

// streamLoginMargin is the login lifetime a stream session needs beyond its
// steady duration: setup, the last step and cleanup.
const streamLoginMargin = 10 * time.Minute

// pin returns the current client for one stream session, rotating first
// when its request budget is spent or its login expires within need. A
// session cannot log in again (its resources are bound to the login that
// created them), and a desktop session's lifetime ends with its login.
func (a *UserAPI) pin(ctx context.Context, need time.Duration, slots int) (*lockedClient, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	// Reserve all admissions before another session can pin this login.
	// Userclient allows 1024 request files. Even counting two files per
	// mutation (including exec identities), a 512-slot profile fits. Keep
	// the usual 400-request rotation threshold for starting new work.
	const maxReservedRequests = 1024 / 2
	if slots < 0 || slots > maxReservedRequests {
		return nil, errors.New("invalid file transfer reservation")
	}
	if a.client == nil || a.requests >= requestsPerState || a.requests+slots > maxReservedRequests || time.Until(a.client.LoginExpiresAt()) < need {
		if err := a.rotateLocked(ctx); err != nil {
			return nil, err
		}
	}
	if time.Until(a.client.LoginExpiresAt()) < need {
		return nil, errors.New("insufficient remaining login lifetime for stream")
	}
	if a.pins == nil {
		a.pins = map[*userclient.Client]int{}
	}
	a.pins[a.client]++
	a.requests += slots
	return &lockedClient{a: a, c: a.client, remaining: slots}, nil
}

// unpin ends a session's use of c, closing c if a rotation retired it.
func (l *lockedClient) unpin() {
	a, c := l.a, l.c
	a.mu.Lock()
	defer a.mu.Unlock()
	// A retired client admits no new sessions. Never refund its unused
	// reservations to the replacement profile.
	if c == a.client {
		a.requests -= l.remaining
	}
	if a.pins[c]--; a.pins[c] > 0 {
		return
	}
	delete(a.pins, c)
	if a.retired[c] {
		delete(a.retired, c)
		c.Close()
	}
}

// lockedClient serializes one session's control-plane calls on its pinned
// client. It never logs in again: a new login could not act on the
// session's resources, so an expired login fails the session.
type lockedClient struct {
	a         *UserAPI
	c         *userclient.Client
	remaining int
}

func (l *lockedClient) call(fn func(c *userclient.Client) error) error {
	a := l.a
	a.mu.Lock()
	defer a.mu.Unlock()
	return fn(l.c)
}

func (l *lockedClient) CreateTerminal(ctx context.Context, project, machine, key string, spec guestpty.OpenSpec) (id string, err error) {
	err = l.call(func(c *userclient.Client) (e error) {
		id, e = c.CreateTerminal(ctx, project, machine, key, spec)
		return
	})
	return
}

func (l *lockedClient) AttachTerminal(ctx context.Context, project, machine, id string) (ws *websocket.Conn, err error) {
	err = l.call(func(c *userclient.Client) (e error) { ws, e = c.AttachTerminal(ctx, project, machine, id); return })
	return
}

func (l *lockedClient) CreateDesktop(ctx context.Context, project, machine, key, mode, orientation string) (raw json.RawMessage, err error) {
	err = l.call(func(c *userclient.Client) (e error) {
		raw, e = c.CreateDesktop(ctx, project, machine, key, mode, orientation)
		return
	})
	return
}

func (l *lockedClient) OpenDesktopStream(ctx context.Context, project, machine, id string) (ws *websocket.Conn, err error) {
	err = l.call(func(c *userclient.Client) (e error) { ws, e = c.OpenDesktopStream(ctx, project, machine, id); return })
	return
}

func (l *lockedClient) RevokeDesktop(ctx context.Context, project, machine, id string) (raw json.RawMessage, err error) {
	err = l.call(func(c *userclient.Client) (e error) { raw, e = c.RevokeDesktop(ctx, project, machine, id); return })
	return
}

func (l *lockedClient) CreateFileTransfer(ctx context.Context, request, project, machine string, in userclient.FileTransferInput) (t userclient.FileTransfer, err error) {
	err = l.call(func(c *userclient.Client) (e error) {
		if l.remaining == 0 {
			return errors.New("file transfer reservation exhausted")
		}
		// Even a failed admission may have written its request identity.
		l.remaining--
		t, e = c.CreateFileTransfer(ctx, request, project, machine, in)
		return
	})
	return
}

// Pinning extends an existing request file on the original login. It does
// not consume another request slot, even across a shared-client rotation.
func (l *lockedClient) PinFileTransfer(request, project, machine string, t userclient.FileTransfer) error {
	l.a.mu.Lock()
	defer l.a.mu.Unlock()
	return l.c.PinFileTransfer(request, project, machine, t)
}

func (l *lockedClient) FileTransferAction(ctx context.Context, project, machine, id, action string) (t userclient.FileTransfer, err error) {
	err = l.call(func(c *userclient.Client) (e error) {
		t, e = c.FileTransferAction(ctx, project, machine, id, action)
		return
	})
	return
}

func (l *lockedClient) AttachFileTransfer(ctx context.Context, project, machine string, t userclient.FileTransfer) (ws *websocket.Conn, err error) {
	err = l.call(func(c *userclient.Client) (e error) { ws, e = c.AttachFileTransfer(ctx, project, machine, t); return })
	return
}

var _ streamdriver.Client = (*lockedClient)(nil)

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
	IntegrityOverflow bool           `json:"integrity_overflow,omitempty"`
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

// Each completed step records exactly one latency, even if a later
// transfer or cleanup fails. Check counts before Histogram.Merge, which
// ignores malformed shapes and adds buckets without overflow checks.
func (s *StreamRecord) validStepLatency() bool {
	h := s.Latency
	if s.Steps == 0 {
		return len(h.Counts) == 0 && h.Sum == 0 && h.Max == 0
	}
	if len(h.Counts) != len(streamdriver.Bounds)+1 || h.Max < 0 || h.Sum < h.Max ||
		math.IsNaN(h.Sum) || math.IsNaN(h.Max) || math.IsInf(h.Sum, 0) {
		return false
	}
	remaining := int64(s.Steps)
	last := -1
	for i, n := range h.Counts {
		if n < 0 || n > remaining {
			return false
		}
		remaining -= n
		if n > 0 {
			last = i
		}
	}
	// Observe uses inclusive upper bounds and a final overflow bucket.
	return remaining == 0 && last >= 0 &&
		(last == 0 || h.Max > streamdriver.Bounds[last-1]) &&
		(last == len(streamdriver.Bounds) || h.Max <= streamdriver.Bounds[last])
}

// runFile counts one upload and at least one verified download. A failed
// session may have opened a stream without finishing that transfer.
func (info RunInfo) validFileTransfers(s *StreamRecord) bool {
	if s.Kind != streamdriver.File || s.Error != "" {
		return true
	}
	var payload, limit int
	if info.Stream != nil {
		payload, limit = info.Stream.PayloadBytes, info.Stream.MaxTransfers
	}
	// Match streamdriver.Spec.Validate for default and legacy settings.
	if payload == 0 {
		payload = 64 << 10
	}
	if limit == 0 {
		limit = 32
	}
	return payload > 0 && payload <= streamdriver.MaxPayloadBytes && limit <= streamdriver.MaxTransfers &&
		s.Steps >= 2 && s.Steps <= limit && s.Streams == s.Steps && s.Bytes == int64(payload)*int64(s.Steps)
}

func streamStats(records []StreamRecord) ([]StreamStats, bool) {
	valid := true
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
		// Combined reports can overflow even if each tenant fits alone.
		if !s.validStepLatency() || s.Steps > math.MaxInt-st.Steps {
			valid = false
		} else {
			st.Steps += s.Steps
			hist[k].Merge(s.Latency)
		}
		st.Bytes += s.Bytes
		if s.IntegrityFailures > math.MaxInt-st.IntegrityFailures {
			st.IntegrityOverflow = true
			st.IntegrityFailures = math.MaxInt
		} else {
			st.IntegrityFailures += s.IntegrityFailures
		}
		st.SessionSeconds += s.Seconds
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
	return out, valid
}

func (info RunInfo) streamAttempt(s *StreamRecord) bool {
	return info.Mix.Stream > 0 && info.duringSteady(s.Phase, s.Time) && s.Worker > 0 && s.Worker <= info.Workers &&
		validMachineLabel(s.Machine) && slices.Contains(streamdriver.Kinds, s.Kind) &&
		(info.Stream == nil || len(info.Stream.Kinds) == 0 || slices.Contains(info.Stream.Kinds, string(s.Kind)))
}

// CheckStreamActions pairs every attempt with its workload event before
// pooling tenants. Each worker records the stream first, then its action.
// Other workers can finish in a different order between the two writes.
func (info RunInfo) CheckStreamActions(events []Event, records []StreamRecord) Check {
	c := Check{Name: "stream_actions", Target: info.RunID, Status: "fail", Limit: "one matching action per stream attempt"}
	queues := make(map[int][]int)
	steps := make(map[streamdriver.Kind]int)
	for i := range records {
		s := &records[i]
		if !info.streamAttempt(s) {
			c.Detail = "stream outside configured workload"
			return c
		}
		if !info.validFileTransfers(s) || !s.validStepLatency() || s.Steps > math.MaxInt-steps[s.Kind] {
			c.Detail = "inconsistent stream transfer or step latency evidence"
			return c
		}
		steps[s.Kind] += s.Steps
		queues[s.Worker] = append(queues[s.Worker], i)
	}
	last := make(map[int]time.Time)
	for i := range events {
		e := &events[i]
		if !strings.HasPrefix(e.Action, "stream_") && e.Action != "stream" {
			continue
		}
		q := queues[e.Worker]
		if len(q) == 0 {
			c.Detail = "stream action without an attempt"
			return c
		}
		s := &records[q[0]]
		queues[e.Worker] = q[1:]
		outcome, category := "success", ""
		if s.Error != "" {
			outcome, category = "failure", errorCategory(streamFailure(s.Error))
		}
		if !info.duringSteady(e.Phase, e.Time) || e.Time.Before(s.Time) || s.Time.Before(last[e.Worker]) ||
			e.Machine != s.Machine || e.Action != "stream_"+string(s.Kind) || e.Outcome != outcome || e.Error != category ||
			e.Step != "" || e.Operation != "" || e.ClientWindow != nil {
			c.Detail = "stream and action disagree"
			return c
		}
		last[e.Worker] = e.Time
		c.Final++
	}
	if int(c.Final) != len(records) {
		c.Detail = "stream attempt without an action"
		return c
	}
	c.Status = "pass"
	return c
}

func (s *StreamRecord) verifiedTraffic() bool {
	return s.Streams > 0 && s.Steps > 0 && s.Error == "" && s.IntegrityFailures == 0
}

func (rep *Report) verifiedSessions(info RunInfo, events []Event, records []StreamRecord) int {
	c := info.CheckStreamActions(events, records)
	if c.Status == "fail" || len(records) > 0 || info.Mix.Stream > 0 {
		rep.Checks = append(rep.Checks, c)
	}
	if c.Status == "fail" {
		return 0
	}
	n := 0
	for _, s := range records {
		if s.verifiedTraffic() {
			n++
		}
	}
	return n
}

// addStreams adds the stream section and its checks, then re-derives Pass.
// Stream failures already count in action_failure_ratio through their
// events; stream_integrity fails on any verification failure, and
// stream_sessions requires verified traffic when the mix asked for streams.
func addStreams(rep *Report, info RunInfo, events []Event, records []StreamRecord) {
	addStreamChecks(rep, info, records, rep.verifiedSessions(info, events, records))
}

// In a combined report each run supplies its own steady interval.
func addStreamChecks(rep *Report, info RunInfo, records []StreamRecord, verified int) {
	var valid bool
	rep.Streams, valid = streamStats(records)
	if !valid {
		rep.Checks = append(rep.Checks, Check{Name: "stream_latency", Status: "fail", Detail: "invalid or overflowing step histogram"})
	}
	if len(records) == 0 && info.Mix.Stream == 0 {
		return
	}
	// Judge each session before summing. Neither overflow nor a missing
	// increment on a reported integrity error may hide a mismatch.
	integrity := 0.0
	intact := true
	for _, s := range records {
		integrity += float64(s.IntegrityFailures)
		if s.IntegrityFailures != 0 || s.Error == "integrity" {
			intact = false
		}
	}
	rep.Checks = append(rep.Checks,
		Check{Name: "stream_sessions", Status: statusOf(info.Mix.Stream == 0 || verified > 0), Final: float64(verified), Limit: "> 0 verified sessions when mix.stream > 0"},
		Check{Name: "stream_integrity", Status: statusOf(intact), Final: integrity, Limit: "0 echo, framebuffer or content mismatches"})
	rep.Pass = passOf(rep.Checks)
}

func streamMarkdown(b *strings.Builder, r Report) {
	if len(r.Streams) == 0 {
		return
	}
	b.WriteString("\n## Browser streams (client-observed, per step)\n\n| Kind | Sessions | Failures | Streams | Steps | Bytes | Integrity failures | p50 s | p90 s | p99 s | max s | Closes | Errors |\n| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for _, s := range r.Streams {
		count := fmt.Sprint(s.IntegrityFailures)
		if s.IntegrityOverflow {
			count = "overflow"
		}
		fmt.Fprintf(b, "| %s | %d | %d | %d | %d | %d | %s | %s | %s | %s | %s | %v | %v |\n", s.Kind, s.Sessions, s.Failures, s.Streams, s.Steps, s.Bytes, count, f3(s.P50), f3(s.P90), f3(s.P99), f3(s.Max), s.Closes, s.Errors)
	}
}
