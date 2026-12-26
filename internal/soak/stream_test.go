package soak

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	fs "github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/guestpty"
	"github.com/shapehost/shapebox/internal/streamdriver"
	"github.com/shapehost/shapebox/internal/userclient"
)

// streamCluster is the fake cluster plus a scripted stream driver.
type streamCluster struct {
	*fakeCluster
	mu     sync.Mutex
	specs  []streamdriver.Spec
	result func(spec streamdriver.Spec) streamdriver.Result
}

func (s *streamCluster) Stream(ctx context.Context, spec streamdriver.Spec) streamdriver.Result {
	s.mu.Lock()
	s.specs = append(s.specs, spec)
	s.mu.Unlock()
	if s.result != nil {
		return s.result(spec)
	}
	var h streamdriver.Histogram
	h.Observe(0.004)
	h.Observe(0.2)
	res := streamdriver.Result{Kind: spec.Kind, Seconds: 0.21, Streams: 1, Steps: 2, Bytes: 100, Latency: h, Close: streamdriver.ClientClosed, Closes: map[string]int{"client_closed": 1}}
	if spec.Kind == streamdriver.File {
		if err := spec.Validate(); err != nil {
			return streamdriver.Result{Kind: spec.Kind, Error: "invalid_spec"}
		}
		res.Streams = 2
		res.Bytes = 2 * int64(spec.PayloadBytes)
		res.Close = streamdriver.Close{Category: "session_ended"}
		res.Closes = map[string]int{"session_ended": 2}
	}
	return res
}

func runStreams(t *testing.T, api API, f *fakeCluster, mutate func(*Config)) (Report, Config) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(f.cpMetrics())) }))
	defer srv.Close()
	c := testConfig(t, Target{Name: "control-plane", URL: srv.URL + "/metrics"})
	c.Mix = Mix{Create: 1, Stream: 6}
	c.Stream = nil
	if mutate != nil {
		mutate(&c)
	}
	c.PollInterval, c.SampleInterval = Duration{time.Second}, Duration{time.Second}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.PollInterval, c.SampleInterval = Duration{5 * time.Millisecond}, Duration{50 * time.Millisecond}
	rec, err := OpenRecorder(c.OutputDirectory)
	if err != nil {
		t.Fatal(err)
	}
	r := &Runner{Cfg: c, API: api, Rec: rec, Scraper: NewScraper(c.KeepBucketsFor)}
	rep, err := r.Run(context.Background(), "test")
	if err != nil {
		t.Fatal(err)
	}
	again, err := BuildReport(c.OutputDirectory)
	if err != nil || again.Pass != rep.Pass || len(again.Streams) != len(rep.Streams) || len(again.Checks) != len(rep.Checks) {
		t.Fatalf("report not reproducible: %v", err)
	}
	return rep, c
}

func TestStreamActionRecordsSessions(t *testing.T) {
	f := newFakeCluster()
	api := &streamCluster{fakeCluster: f}
	// Paced so that no kind reaches its row budget.
	rep, c := runStreams(t, api, f, func(c *Config) { c.ThinkTime = Duration{10 * time.Millisecond} })
	if !rep.Pass {
		t.Fatalf("run failed:\n%s", Markdown(rep))
	}
	records, err := ReadStreams(c.OutputDirectory)
	if err != nil || len(records) == 0 || len(records) != len(api.specs) {
		t.Fatalf("records %d specs %d err %v", len(records), len(api.specs), err)
	}
	// Kinds rotate in configured order (workers interleave, so the counts
	// differ by at most one); every spec targets a harness machine.
	kinds := map[streamdriver.Kind]int{}
	for _, s := range api.specs {
		kinds[s.Kind]++
	}
	lo, hi := len(api.specs), 0
	for _, k := range streamdriver.Kinds {
		lo, hi = min(lo, kinds[k]), max(hi, kinds[k])
	}
	if len(kinds) != 3 || hi-lo > 1 {
		t.Fatalf("kinds %v", kinds)
	}
	for i, s := range api.specs {
		if s.Project != "p1" || s.Machine == "" || s.Duration != 5*time.Minute || s.Interval != time.Second || s.StepTimeout != 15*time.Second {
			t.Fatalf("spec %d: %+v", i, s)
		}
	}
	for _, r := range records {
		if r.Phase != PhaseSteady || !strings.HasPrefix(r.Machine, "m") || r.Worker < 1 || r.Steps != 2 {
			t.Fatalf("record %+v", r)
		}
	}
	events, _ := ReadEvents(c.OutputDirectory)
	streamEvents := 0
	for _, e := range events {
		if strings.HasPrefix(e.Action, "stream_") {
			streamEvents++
			if e.Outcome != "success" || e.Machine == "" {
				t.Fatalf("event %+v", e)
			}
		}
	}
	if streamEvents != len(records) {
		t.Fatalf("events %d records %d", streamEvents, len(records))
	}
	total := 0
	for _, s := range rep.Streams {
		total += s.Sessions
		closed := s.Closes["client_closed"] == s.Sessions
		if s.Kind == "file" {
			closed = s.Closes["session_ended"] == 2*s.Sessions && s.Bytes == int64(s.Sessions)*(128<<10)
		}
		if s.Steps != 2*s.Sessions || s.P50 != 0.005 || s.P99 != 0.2 || s.Max != 0.2 || !closed || s.Failures != 0 {
			t.Fatalf("stats %+v", s)
		}
	}
	if total != len(records) || check(rep, "stream_sessions").Status != "pass" || check(rep, "stream_integrity").Status != "pass" {
		t.Fatalf("report %+v", rep.Checks)
	}
	if !strings.Contains(Markdown(rep), "## Browser streams") {
		t.Fatal("markdown section missing")
	}
	var info RunInfo
	b, _ := os.ReadFile(filepath.Join(c.OutputDirectory, RunFile))
	json.Unmarshal(b, &info)
	if info.Stream == nil || len(info.Stream.Kinds) != 3 || info.Mix.Stream != 6 {
		t.Fatalf("run.json %+v", info)
	}
}

func TestStreamFailuresFailTheRun(t *testing.T) {
	f := newFakeCluster()
	api := &streamCluster{fakeCluster: f, result: func(spec streamdriver.Spec) streamdriver.Result {
		return streamdriver.Result{Kind: spec.Kind, Streams: 2, Steps: 1, Bytes: 64 << 10, Latency: testStepLatency(1), IntegrityFailures: 1, Error: "integrity"}
	}}
	rep, c := runStreams(t, api, f, func(c *Config) { c.Stream = &StreamConfig{Kinds: []string{"file"}} })
	if rep.Pass || check(rep, "stream_integrity").Status != "fail" || check(rep, "stream_integrity").Final == 0 || check(rep, "action_failure_ratio").Status != "fail" {
		t.Fatalf("checks %+v", rep.Checks)
	}
	if len(rep.Streams) != 1 || rep.Streams[0].Kind != "file" || rep.Streams[0].Errors["integrity"] != rep.Streams[0].Sessions || rep.Streams[0].Failures != rep.Streams[0].Sessions {
		t.Fatalf("streams %+v", rep.Streams)
	}
	events, _ := ReadEvents(c.OutputDirectory)
	for _, e := range events {
		if e.Action == "stream_file" && (e.Outcome != "failure" || e.Error != "stream_integrity") {
			t.Fatalf("event %+v", e)
		}
	}
	// A typed close is a failed session but not an integrity failure.
	f = newFakeCluster()
	api = &streamCluster{fakeCluster: f, result: func(spec streamdriver.Spec) streamdriver.Result {
		return streamdriver.Result{Kind: spec.Kind, Error: "capacity", Close: streamdriver.Close{Code: 4429, Reason: "capacity", Category: "capacity"}, Closes: map[string]int{"capacity": 1}}
	}}
	rep, _ = runStreams(t, api, f, nil)
	if check(rep, "stream_integrity").Status != "pass" || check(rep, "action_failure_ratio").Status != "fail" {
		t.Fatalf("checks %+v", rep.Checks)
	}
	for _, s := range rep.Streams {
		if s.Closes["capacity"] != s.Sessions || s.Errors["capacity"] != s.Sessions {
			t.Fatalf("streams %+v", s)
		}
	}
}

func TestStreamActionWithoutStreamAPI(t *testing.T) {
	f := newFakeCluster()
	rep, _ := runStreams(t, f, f, nil)
	for _, a := range rep.Actions {
		if strings.HasPrefix(a.Action, "stream_") && a.Errors["stream_stream_unsupported"] != a.Count {
			t.Fatalf("action %+v", a)
		}
	}
	if rep.Pass {
		t.Fatal("unsupported streams passed")
	}
}

func TestStreamSessionsCheckWhenNoneRan(t *testing.T) {
	info := RunInfo{Mix: Mix{Create: 1, Stream: 1}}
	rep := Report{Pass: true}
	addStreams(&rep, info, nil, nil)
	if rep.Pass || check(rep, "stream_sessions").Status != "fail" {
		t.Fatalf("%+v", rep)
	}
	rep = Report{Pass: true}
	addStreams(&rep, RunInfo{Mix: Mix{Create: 1}}, nil, nil)
	if !rep.Pass || len(rep.Checks) != 0 || rep.Streams != nil {
		t.Fatalf("%+v", rep)
	}
	// An earlier failed check keeps the report failed.
	rep = Report{Pass: false, Checks: []Check{{Name: "x", Status: "fail"}}}
	addStreams(&rep, info, nil, []StreamRecord{{Result: streamdriver.Result{Kind: "terminal"}}})
	if rep.Pass {
		t.Fatal("failed check ignored")
	}
}

func TestStreamConfigValidation(t *testing.T) {
	base := testConfig(t, Target{Name: "cp", URL: "http://127.0.0.1:9464/metrics"})
	base.PollInterval, base.SampleInterval = Duration{time.Second}, Duration{time.Second}
	cfg := base
	cfg.Mix.Stream = 2
	if err := cfg.Validate(); err != nil || cfg.Stream == nil || cfg.Stream.MaxTransfers != 32 || cfg.Stream.RowBudget != 900 || len(cfg.Stream.Kinds) != 3 || cfg.Stream.SessionDuration.Duration != 5*time.Minute || cfg.Stream.StepTimeout.Duration != 15*time.Second || cfg.Stream.Interval.Duration != time.Second {
		t.Fatalf("defaults %+v %v", cfg.Stream, err)
	}
	cfg = base
	cfg.Mix.Stream = -1
	if cfg.Validate() == nil {
		t.Fatal("negative stream weight")
	}
	bad := []*StreamConfig{
		{Kinds: []string{"preview"}},
		{Kinds: []string{"file", "file"}},
		{Kinds: []string{"terminal"}, SessionDuration: Duration{56 * time.Minute}},
		{Interval: Duration{31 * time.Second}},
		{PayloadBytes: streamdriver.MaxPayloadBytes + 1},
		{DesktopMode: "android"},
		{Kinds: []string{"file"}, SessionDuration: Duration{15 * time.Minute}},
		{Kinds: []string{"desktop"}, SessionDuration: Duration{26 * time.Minute}},
		{MaxTransfers: 513},
		{RowBudget: 1025},
		{RowBudget: -1},
		{MaxTransfers: 64, RowBudget: 63},
	}
	for i, s := range bad {
		cfg = base
		cfg.Mix.Stream = 1
		cfg.Stream = s
		if cfg.Validate() == nil {
			t.Fatalf("case %d accepted", i)
		}
	}
	// A stream block without mix.stream is checked but drives nothing.
	cfg = base
	cfg.Stream = &StreamConfig{Kinds: []string{"file"}, SessionDuration: Duration{time.Hour}, StepTimeout: Duration{10 * time.Second}}
	cfg.ActionTimeout = Duration{2 * time.Hour}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	// The action timeout must hold one session plus three step timeouts.
	cfg = base
	cfg.Mix.Stream = 1
	cfg.Stream = &StreamConfig{SessionDuration: Duration{10 * time.Minute}, StepTimeout: Duration{time.Minute}}
	cfg.ActionTimeout = Duration{13 * time.Minute}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cfg.Stream = &StreamConfig{SessionDuration: Duration{10 * time.Minute}, StepTimeout: Duration{time.Minute}}
	cfg.ActionTimeout = Duration{13*time.Minute - time.Second}
	if cfg.Validate() == nil {
		t.Fatal("tight action timeout accepted")
	}
}

func TestLoadConfigStreamBlock(t *testing.T) {
	c := testConfig(t, Target{Name: "cp", URL: "http://127.0.0.1:9464/metrics"})
	c.Mix.Stream = 1
	c.Stream = &StreamConfig{Kinds: []string{"terminal", "file"}, SessionDuration: Duration{30 * time.Minute}, PayloadBytes: 1 << 20, DesktopMode: "control"}
	c.PollInterval, c.SampleInterval = Duration{time.Second}, Duration{time.Second}
	c.ActionTimeout = Duration{45 * time.Minute}
	b, _ := json.Marshal(c)
	path := filepath.Join(t.TempDir(), "c.json")
	os.WriteFile(path, b, 0o600)
	got, err := LoadConfig(path)
	if err != nil || got.Stream == nil || got.Stream.SessionDuration.Duration != 30*time.Minute || got.Stream.PayloadBytes != 1<<20 || got.Mix.Stream != 1 {
		t.Fatalf("%+v %v", got.Stream, err)
	}
	var raw map[string]any
	json.Unmarshal(b, &raw)
	raw["stream"].(map[string]any)["ticket"] = "x"
	b, _ = json.Marshal(raw)
	os.WriteFile(path, b, 0o600)
	if _, err = LoadConfig(path); err == nil {
		t.Fatal("unknown stream field accepted")
	}
}

// fakeControlPlane answers login, issues a terminal and its ticket, then
// refuses the upgrade; it also admits file transfers and refuses prepare.
func fakeControlPlane(t *testing.T, logins *int) *httptest.Server {
	var mu sync.Mutex
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v1/login":
			mu.Lock()
			*logins++
			mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: "shapebox-dev", Value: "cookie-secret-value", Path: "/", HttpOnly: true})
			json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": "u1"}, "csrf": "csrf-secret-value", "expires_at": time.Now().Add(time.Hour)})
		case strings.HasSuffix(r.URL.Path, "/terminals"):
			w.WriteHeader(202)
			json.NewEncoder(w).Encode(map[string]any{"terminal": map[string]string{"id": strings.Repeat("7", 32)}})
		case strings.HasSuffix(r.URL.Path, "/tickets"):
			w.WriteHeader(201)
			json.NewEncoder(w).Encode(map[string]any{"ticket": "ticket-secret-value", "expires_at": time.Now().Add(time.Minute)})
		case strings.HasSuffix(r.URL.Path, "/attach"):
			w.WriteHeader(429)
			json.NewEncoder(w).Encode(map[string]string{"error": "terminal_capacity", "scope": "project"})
		case strings.HasSuffix(r.URL.Path, "/file-transfers"):
			var in struct {
				userclient.FileTransferInput
			}
			json.NewDecoder(r.Body).Decode(&in)
			w.WriteHeader(202)
			json.NewEncoder(w).Encode(map[string]any{"transfer": userclient.FileTransfer{ID: strings.Repeat("f", 32), Input: in.FileTransferInput, Phase: "pending_discovery"}})
		default:
			w.WriteHeader(409)
			json.NewEncoder(w).Encode(map[string]string{"error": "conflict"})
		}
	}))
}

func TestUserAPIStreamKeepsSecretsOutOfRecords(t *testing.T) {
	logins := 0
	srv := fakeControlPlane(t, &logins)
	defer srv.Close()
	cfg := testConfig(t, Target{Name: "cp", URL: "http://127.0.0.1:9464/metrics"})
	cfg.Origin, cfg.DevLoopback = srv.URL, true
	state, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	os.Chmod(state, 0o700)
	cfg.StateDirectory = state
	var api *UserAPI
	api, err = NewUserAPI(context.Background(), cfg, "r1")
	if err != nil {
		t.Fatal(err)
	}
	defer api.Close()
	spec := streamdriver.Spec{Kind: streamdriver.Terminal, Project: strings.Repeat("a", 32), Machine: strings.Repeat("b", 32), Duration: time.Second}
	res := api.Stream(context.Background(), spec)
	if res.Error != "refused_http_429" || res.Close.Code != 429 {
		t.Fatalf("result %+v", res)
	}
	rec, err := OpenRecorder(cfg.OutputDirectory)
	if err != nil {
		t.Fatal(err)
	}
	rec.Stream(StreamRecord{Phase: PhaseSteady, Machine: "m00001", Result: res})
	rec.Close()
	b, err := os.ReadFile(filepath.Join(cfg.OutputDirectory, StreamsFile))
	if err != nil || len(b) == 0 {
		t.Fatal(err)
	}
	for _, secret := range []string{"ticket-secret-value", "cookie-secret-value", "csrf-secret-value", "password"} {
		if strings.Contains(string(b), secret) {
			t.Fatalf("streams.jsonl carries %s", secret)
		}
	}
	// A file admission writes a request file: it counts toward rotation.
	api.mu.Lock()
	api.requests = requestsPerState - 1
	api.mu.Unlock()
	spec.Kind = streamdriver.File
	first := api.Stream(context.Background(), spec)
	api.mu.Lock()
	requests, rotation := api.requests, api.rotation
	api.mu.Unlock()
	if first.Error != "api_conflict" || requests != requestsPerState || rotation != 1 || logins != 1 {
		t.Fatalf("first %+v requests %d rotation %d logins %d", first, requests, rotation, logins)
	}
	second := api.Stream(context.Background(), spec)
	api.mu.Lock()
	requests, rotation = api.requests, api.rotation
	api.mu.Unlock()
	if second.Error != "api_conflict" || requests != 1 || rotation != 2 || logins != 2 {
		t.Fatalf("second %+v requests %d rotation %d logins %d", second, requests, rotation, logins)
	}
}

func TestStreamRowBudget(t *testing.T) {
	f := newFakeCluster()
	api := &streamCluster{fakeCluster: f}
	_, c := runStreams(t, api, f, func(c *Config) {
		c.Stream = &StreamConfig{Kinds: []string{"terminal", "file"}, MaxTransfers: 4, RowBudget: 9}
	})
	kinds := map[streamdriver.Kind]int{}
	for _, s := range api.specs {
		kinds[s.Kind]++
		if s.MaxTransfers != 4 {
			t.Fatalf("spec %+v", s)
		}
	}
	// Nine terminal sessions, and two file sessions of four transfers each.
	if kinds[streamdriver.Terminal] != 9 || kinds[streamdriver.File] != 2 {
		t.Fatalf("kinds %v", kinds)
	}
	records, _ := ReadStreams(c.OutputDirectory)
	if len(records) != 11 {
		t.Fatalf("records %d", len(records))
	}
}

// cookieControlPlane gives each login its own cookie and records the cookie
// of every terminal create.
func cookieControlPlane(t *testing.T, seen *[]string) *httptest.Server {
	var mu sync.Mutex
	logins := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path == "/v1/login" {
			logins++
			http.SetCookie(w, &http.Cookie{Name: "shapebox-dev", Value: fmt.Sprintf("login-%d", logins), Path: "/", HttpOnly: true})
			json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": "u1"}, "csrf": "c", "expires_at": time.Now().Add(time.Duration(logins) * time.Hour)})
			return
		}
		c, _ := r.Cookie("shapebox-dev")
		*seen = append(*seen, c.Value)
		w.WriteHeader(409)
		json.NewEncoder(w).Encode(map[string]string{"error": "conflict"})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestStreamSessionKeepsItsLoginAcrossRotation(t *testing.T) {
	var seen []string
	srv := cookieControlPlane(t, &seen)
	cfg := testConfig(t, Target{Name: "cp", URL: "http://127.0.0.1:9464/metrics"})
	cfg.Origin, cfg.DevLoopback = srv.URL, true
	state, _ := filepath.EvalSymlinks(t.TempDir())
	os.Chmod(state, 0o700)
	cfg.StateDirectory = state
	api, err := NewUserAPI(context.Background(), cfg, "r1")
	if err != nil {
		t.Fatal(err)
	}
	defer api.Close()
	pinned, err := api.pin(context.Background(), time.Minute, 0)
	if err != nil {
		t.Fatal(err)
	}
	l := pinned
	// Another worker rotates the shared client while the session runs.
	api.mu.Lock()
	if err = api.rotateLocked(context.Background()); err != nil {
		t.Fatal(err)
	}
	current := api.client
	retired := api.retired[pinned.c]
	api.mu.Unlock()
	if current == pinned.c || !retired {
		t.Fatal("rotation did not retire the pinned client")
	}
	key, _ := userclient.NewStreamKey()
	p, m := strings.Repeat("a", 32), strings.Repeat("b", 32)
	if _, err = l.CreateTerminal(context.Background(), p, m, key, terminalOpenSpec); err == nil {
		t.Fatal("conflict accepted")
	}
	// The pinned session still speaks as the first login; new work uses the second.
	if _, err = (&lockedClient{a: api, c: current}).CreateTerminal(context.Background(), p, m, key, terminalOpenSpec); err == nil {
		t.Fatal("conflict accepted")
	}
	if len(seen) != 2 || seen[0] != "login-1" || seen[1] != "login-2" {
		t.Fatalf("cookies %v", seen)
	}
	pinned.unpin()
	api.mu.Lock()
	left := len(api.retired) + len(api.pins)
	api.mu.Unlock()
	if left != 0 {
		t.Fatal("retired client kept after its last session")
	}
}

var terminalOpenSpec = guestpty.OpenSpec{Rows: 24, Cols: 80, IdleTimeoutMS: 60000, MaxLifetimeMS: 600000}

func TestStreamPinRotatesALoginThatWouldExpireMidSession(t *testing.T) {
	var seen []string
	srv := cookieControlPlane(t, &seen)
	cfg := testConfig(t, Target{Name: "cp", URL: "http://127.0.0.1:9464/metrics"})
	cfg.Origin, cfg.DevLoopback = srv.URL, true
	state, _ := filepath.EvalSymlinks(t.TempDir())
	os.Chmod(state, 0o700)
	cfg.StateDirectory = state
	api, err := NewUserAPI(context.Background(), cfg, "r1")
	if err != nil {
		t.Fatal(err)
	}
	defer api.Close()
	// The initial login lasts an hour, the next lasts two.
	short, err := api.pin(context.Background(), 25*time.Minute+streamLoginMargin, 0)
	if err != nil {
		t.Fatal(err)
	}
	short.unpin()
	long, err := api.pin(context.Background(), 55*time.Minute+streamLoginMargin, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer long.unpin()
	api.mu.Lock()
	rotation := api.rotation
	api.mu.Unlock()
	if short.c == long.c || rotation != 2 || time.Until(long.c.LoginExpiresAt()) < 55*time.Minute+streamLoginMargin {
		t.Fatalf("rotation %d, same client %v", rotation, short.c == long.c)
	}
}

func fileStreamAPI(t *testing.T) *UserAPI {
	t.Helper()
	logins := 0
	srv := fakeControlPlane(t, &logins)
	t.Cleanup(srv.Close)
	cfg := testConfig(t, Target{Name: "cp", URL: "http://127.0.0.1:9464/metrics"})
	cfg.Origin, cfg.DevLoopback = srv.URL, true
	state, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(state, 0700); err != nil {
		t.Fatal(err)
	}
	cfg.StateDirectory = state
	ctx := context.Background()
	api, err := NewUserAPI(ctx, cfg, "r1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(api.Close)
	return api
}

func TestStreamFilePinFollowsOriginalLoginAcrossRotation(t *testing.T) {
	api := fileStreamAPI(t)
	ctx := t.Context()
	l, err := api.pin(ctx, time.Minute, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer l.unpin()
	p, m := strings.Repeat("a", 32), strings.Repeat("b", 32)
	const request = "stream-test"
	transfer, err := l.CreateFileTransfer(ctx, request, p, m, userclient.FileTransferInput{Action: "get", Name: "fixture", MaxBytes: 10})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	h := strings.Repeat("c", 64)
	transfer.Phase = "prepared"
	transfer.Command = &fs.Command{Version: fs.Version, Runtime: fs.Runtime{
		GuestBootID: "11111111-1111-4111-8111-111111111111", AgentEpoch: strings.Repeat("e", 32),
		ProjectID: p, MachineID: m, AssignmentID: strings.Repeat("1", 32),
		StartOperationID: strings.Repeat("2", 32), StartCommandSHA256: h,
		NodeID: "node-1", NodeGenerationSHA256: h, MachineGeneration: 1, AssignmentEpoch: 1,
	}, TransferID: transfer.ID, Action: "get", Name: "fixture", MaxBytes: 10, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	ch, err := transfer.Command.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	transfer.Descriptor = &fs.Descriptor{Version: fs.Version, TransferID: transfer.ID, CommandSHA256: ch, Size: 5, ContentSHA256: h}
	if err = l.PinFileTransfer(request, p, m, transfer); err != nil || api.requests != 2 || l.remaining != 1 {
		t.Fatalf("first pin: err=%v requests=%d", err, api.requests)
	}
	api.mu.Lock()
	err = api.rotateLocked(ctx)
	api.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err = l.PinFileTransfer(request, p, m, transfer); err != nil || api.requests != 0 {
		t.Fatalf("pin after rotation: err=%v requests=%d", err, api.requests)
	}
	transfer.Descriptor.ContentSHA256 = strings.Repeat("d", 64)
	if err = l.PinFileTransfer(request, p, m, transfer); !errors.Is(err, userclient.ErrTransferBinding) {
		t.Fatal("changed descriptor not rejected as binding drift", err)
	}
	transfer.Descriptor.ContentSHA256 = h
	transfer.Input.Name = "other"
	if err = l.PinFileTransfer(request, p, m, transfer); err == nil {
		t.Fatal("different transfer accepted")
	}
}

func TestStreamConcurrentFileReservationsSurviveRotation(t *testing.T) {
	api := fileStreamAPI(t)
	ctx := t.Context()
	// Even one leftover request plus two maximum sessions would need
	// more than 1024 request files if they shared this login.
	api.requests = requestsPerState - 1
	original := api.client
	type result struct {
		pin *lockedClient
		err error
	}
	ready := make(chan result, 2)
	for range 2 {
		go func() {
			l, err := api.pin(ctx, time.Minute, streamdriver.MaxTransfers)
			ready <- result{l, err}
		}()
	}
	a, b := <-ready, <-ready
	if a.err != nil || b.err != nil {
		t.Fatal(a.err, b.err)
	}
	first, second := a.pin, b.pin
	if first.c == api.client {
		first, second = second, first
	}
	if first.c == original || second.c != api.client || !api.retired[first.c] || api.requests != streamdriver.MaxTransfers {
		t.Fatal("maximum sessions did not reserve separate profiles")
	}
	p, m := strings.Repeat("a", 32), strings.Repeat("b", 32)
	input := userclient.FileTransferInput{Action: "get", Name: "fixture", MaxBytes: 10}
	for _, session := range []*lockedClient{first, second} {
		if _, err := session.CreateFileTransfer(ctx, "stream-one", p, m, input); err != nil {
			t.Fatal(err)
		}
	}
	first.unpin()
	if api.requests != streamdriver.MaxTransfers || len(api.retired) != 0 {
		t.Fatal("retired session changed current budget or stayed open")
	}
	second.unpin()
	if api.requests != 1 || len(api.pins) != 0 {
		t.Fatal("unused slots not returned", api.requests)
	}
}

func TestStreamFileReservationCannotBorrowPeerSlots(t *testing.T) {
	api := fileStreamAPI(t)
	ctx := t.Context()
	a, err := api.pin(ctx, time.Minute, 2)
	if err != nil {
		t.Fatal(err)
	}
	b, err := api.pin(ctx, time.Minute, 2)
	if err != nil {
		t.Fatal(err)
	}
	if a.c != b.c || api.requests != 4 {
		t.Fatal("small sessions should share a profile")
	}
	p, m := strings.Repeat("a", 32), strings.Repeat("b", 32)
	input := userclient.FileTransferInput{Action: "get", Name: "fixture", MaxBytes: 10}
	for _, name := range []string{"stream-first", "stream-second"} {
		if _, err = a.CreateFileTransfer(ctx, name, p, m, input); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = a.CreateFileTransfer(ctx, "stream-third", p, m, input); err == nil {
		t.Fatal("admitted past reservation")
	}
	a.unpin()
	if api.requests != 4 || b.remaining != 2 {
		t.Fatal("peer budget changed")
	}
	b.unpin()
	if api.requests != 2 {
		t.Fatal("used slots returned", api.requests)
	}
}

func TestStreamCreditMatchesRunner(t *testing.T) {
	a, b := overlapping()
	a.finalReserved = a.baselineReserved
	a.streamKinds = []string{"terminal"}
	b.streamKinds = []string{"desktop"}
	good := StreamRecord{Time: at(6), Phase: PhaseSteady, Worker: 2, Machine: "m00001", Result: streamdriver.Result{Kind: streamdriver.Terminal, Streams: 1, Steps: 1, Latency: testStepLatency(1)}}
	b.streams = []StreamRecord{good}
	b.streams[0].Kind = streamdriver.Desktop
	peer := writeRun(t, b)
	for name, mutate := range map[string]func(*StreamRecord){
		"configured":          nil,
		"other tenant kind":   func(s *StreamRecord) { s.Kind = streamdriver.Desktop },
		"guest exec worker":   func(s *StreamRecord) { s.Worker = -1 },
		"drain worker":        func(s *StreamRecord) { s.Worker = 0 },
		"unconfigured worker": func(s *StreamRecord) { s.Worker = 3 },
		"missing machine":     func(s *StreamRecord) { s.Machine = "" },
		"invalid machine":     func(s *StreamRecord) { s.Machine = "m00000" },
	} {
		t.Run(name, func(t *testing.T) {
			r := a
			r.streams = []StreamRecord{good}
			want := mutate == nil
			if !want {
				mutate(&r.streams[0])
			}
			dir := writeRun(t, r)
			single, err := BuildReport(dir)
			if c := check(single, "stream_sessions"); err != nil || c == nil || single.Pass != want || c.Status != statusOf(want) {
				t.Fatalf("single: %v %+v", err, single.Checks)
			}
			both, err := Combine([]string{peer, dir})
			if c := check(both, "run_stream_sessions"); err != nil || c == nil || c.Target != "A" || both.Pass != want || c.Status != statusOf(want) || check(both, "stream_sessions").Final != 1+check(single, "stream_sessions").Final {
				t.Fatalf("combined: %v %+v", err, both.Checks)
			}
		})
	}
}

func TestRecordedStepLatencyFields(t *testing.T) {
	dir := t.TempDir()
	h := testStepLatency(2)
	h.Sum, h.Max = 0, 0
	raw, err := json.Marshal(StreamRecord{Result: streamdriver.Result{Steps: 2, Latency: h}})
	if err != nil {
		t.Fatal(err)
	}
	for name, line := range map[string]string{
		"explicit zero": string(raw),
		"no max":        strings.Replace(string(raw), `,"max":0`, "", 1),
		"no sum":        strings.Replace(string(raw), `,"sum":0`, "", 1),
		"null bucket":   strings.Replace(string(raw), `[2,0,`, `[2,null,`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(dir, StreamsFile), []byte(line+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			rows, err := ReadStreams(dir)
			if name == "explicit zero" {
				if err != nil || len(rows) != 1 || !rows[0].validStepLatency() {
					t.Fatalf("zero reading: %v %+v", err, rows)
				}
			} else if err == nil {
				t.Fatal("accepted incomplete latency")
			}
		})
	}
}

func TestStreamIntegrityEvidence(t *testing.T) {
	for name, line := range map[string]string{
		"missing":   `{}`,
		"negative":  `{"integrity_failures":-1}`,
		"null":      `{"integrity_failures":null}`,
		"duplicate": `{"integrity_failures":1,"integrity_failures":0}`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, StreamsFile), []byte(line+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := ReadStreams(dir); err == nil {
				t.Fatal("accepted invalid integrity evidence")
			}
		})
	}
	maxInt := int(^uint(0) >> 1)
	for name, records := range map[string][]StreamRecord{
		"overflow":                {{Result: streamdriver.Result{IntegrityFailures: maxInt}}, {Result: streamdriver.Result{IntegrityFailures: maxInt}}, {Result: streamdriver.Result{IntegrityFailures: 2}}},
		"error without increment": {{Result: streamdriver.Result{Error: "integrity"}}},
	} {
		t.Run(name, func(t *testing.T) {
			rep := Report{Pass: true}
			addStreams(&rep, RunInfo{}, nil, records)
			if name == "overflow" && (!rep.Streams[0].IntegrityOverflow || rep.Streams[0].IntegrityFailures != maxInt) {
				t.Fatal("wrapped stream mismatch total")
			}
			if rep.Pass || check(rep, "stream_integrity").Status != "fail" {
				t.Fatalf("integrity: %+v", rep.Checks)
			}
		})
	}
}
