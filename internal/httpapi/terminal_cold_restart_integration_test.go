//go:build integration

package httpapi

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestpty"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/qualificationtest"
	"github.com/shapehost/shapebox/internal/streamlimit"
	"github.com/shapehost/shapebox/internal/terminalrelay"
)

// coldRestartGuest is a fake guest PTY agent with the real agent's ordering
// rules (internal/guestprotocol/pty_linux.go): an in-memory agent epoch, one
// writer lease per session, and input/resize sequences that must advance by
// exactly one. reboot() models a cold stop/start: a new agent epoch and no
// sessions, so a generation-1 session can never be adopted.
type coldRestartGuest struct {
	mu       sync.Mutex
	epoch    string
	boots    int
	sessions map[string]*coldRestartPTY
	ops      []string
}
type coldRestartPTY struct {
	identity guestpty.Identity
	lease    string
	sequence uint64
	rows     int
	cols     int
	out      []byte
}

func (g *coldRestartGuest) reboot() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.boots++
	g.epoch = strings.Repeat(string("abcdef"[g.boots%6]), 32)
	g.sessions = map[string]*coldRestartPTY{}
}
func (g *coldRestartGuest) log() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.ops...)
}
func (g *coldRestartGuest) discover(d guestpty.Discovery) *guestpty.DiscoveryResult {
	g.mu.Lock()
	defer g.mu.Unlock()
	hash, _ := d.SHA256()
	g.ops = append(g.ops, fmt.Sprintf("discover gen=%d", d.MachineGeneration))
	return &guestpty.DiscoveryResult{Version: 1, RequestSHA256: hash, AgentEpoch: g.epoch, Capability: guestpty.Capability}
}
func (g *coldRestartGuest) pty(q guestpty.Request) *guestpty.Result {
	g.mu.Lock()
	defer g.mu.Unlock()
	hash, _ := q.SHA256()
	g.ops = append(g.ops, fmt.Sprintf("%s gen=%d seq=%d", q.Op, q.Identity.MachineGeneration, q.Sequence))
	rejected := func(code string) *guestpty.Result {
		return &guestpty.Result{Version: 1, SessionID: q.Identity.SessionID, AgentEpoch: q.Identity.AgentEpoch, RequestSHA256: hash, Status: "rejected", ErrorCode: code}
	}
	if q.Identity.AgentEpoch != g.epoch {
		return rejected("stale_epoch")
	}
	s := g.sessions[q.Identity.SessionID]
	if q.Op == "open" {
		if s == nil {
			s = &coldRestartPTY{identity: q.Identity, lease: fmt.Sprintf("%032x", 0xf0+len(g.sessions)+16*g.boots), rows: q.Open.Rows, cols: q.Open.Cols, out: []byte("$ ")}
			g.sessions[q.Identity.SessionID] = s
		}
	}
	if s == nil {
		return rejected("not_found")
	}
	if s.identity != q.Identity {
		return rejected("conflict")
	}
	r := &guestpty.Result{Version: 1, SessionID: q.Identity.SessionID, AgentEpoch: q.Identity.AgentEpoch, RequestSHA256: hash, Status: "running", NextSequence: s.sequence + 1, NextOffset: uint64(len(s.out)), Rows: s.rows, Cols: s.cols}
	switch q.Op {
	case "open":
		r.WriterLease = s.lease
	case "input", "resize":
		if q.WriterLease != s.lease {
			return rejected("lease_mismatch")
		}
		if q.Sequence != s.sequence+1 {
			return rejected("sequence_gap")
		}
		s.sequence = q.Sequence
		if q.Op == "resize" {
			s.rows, s.cols = q.Rows, q.Cols
		} else {
			s.out = append(s.out, q.Data...)
		}
		r.NextSequence, r.NextOffset, r.Rows, r.Cols = s.sequence+1, uint64(len(s.out)), s.rows, s.cols
	case "read":
		if q.Cursor > uint64(len(s.out)) {
			return rejected("invalid_request")
		}
		n := uint64(len(s.out)) - q.Cursor
		if n > uint64(q.MaxBytes) {
			n = uint64(q.MaxBytes)
		}
		r.Data = append([]byte(nil), s.out[q.Cursor:q.Cursor+n]...)
		r.NextOffset = q.Cursor + n
	case "close":
		delete(g.sessions, q.Identity.SessionID)
		r = &guestpty.Result{Version: 1, SessionID: q.Identity.SessionID, AgentEpoch: q.Identity.AgentEpoch, RequestSHA256: hash, Status: "closed", Closed: true, NextSequence: s.sequence + 1, NextOffset: uint64(len(s.out))}
	}
	return r
}

// coldRestartFixture is terminalRunningFixture with the node certificate and
// the generation-1 start command kept, so the test can drive stop and start.
func coldRestartFixture(t *testing.T) (*eventFixture, *machines.Store, *x509.Certificate, auth.Principal, string, machines.Command, machines.RuntimeObservation, *terminalrelay.Broker) {
	t.Helper()
	return coldRestartSource(t, terminalSource)
}

type coldSourceKind int

const (
	terminalSource coldSourceKind = iota
	linuxForkSource
	androidForkSource
)

func coldRestartSource(t *testing.T, kind coldSourceKind) (*eventFixture, *machines.Store, *x509.Certificate, auth.Principal, string, machines.Command, machines.RuntimeObservation, *terminalrelay.Broker) {
	t.Helper()
	f := newEventFixture(t)
	p, e := f.service.Authenticate(f.ctx, f.token)
	if e != nil {
		t.Fatal(e)
	}
	manifest := map[string]string{"architecture": "amd64", "helper": strings.Repeat("1", 64), "firecracker": strings.Repeat("2", 64), "jailer": strings.Repeat("3", 64), "kernel": strings.Repeat("4", 64), "rootfs": strings.Repeat("5", 64), "data_disk": strings.Repeat("6", 64)}
	diskMiB := int64(1536)
	if kind != terminalSource {
		manifest["initrd"] = strings.Repeat("9", 64)
		diskMiB = 4096 // Hold the stopped source, snapshot and fork together.
	}
	if kind == androidForkSource {
		manifest["kernel"] = hostruntime.AndroidKernelSHA256
	}
	raw, _ := json.Marshal(manifest)
	policy := strings.Repeat("c", 32)
	if _, e = f.db.ExecContext(f.ctx, `INSERT INTO node_artifact_policies(id,issuer_user_id,request_key,pool,manifest,manifest_sha256) VALUES($1,$2,$1,'lab',$3,repeat('e',64))`, policy, p.User.ID, string(raw)); e != nil {
		t.Fatal(e)
	}
	terminalQualifiedNode(t, f.db, f.ctx, "node-a", strings.Repeat("a", 32), "aa", string(raw))
	cert := terminalNodeCert(t, f.db, f.ctx, "node-a")
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	s := machines.NewStoreWithSigner(f.db, signer)
	f.handler.machines = s
	capacity := machines.Capacity{VCPUs: 4, MemoryMiB: 1536, DiskMiB: diskMiB}
	quota := machines.Quota{Pool: "lab", Machines: 4, VCPUs: 10, MemoryMiB: 10000, DiskMiB: 10000}
	spec := machines.TemplateSpec{Name: "terminal", Pool: "lab", ArtifactPolicyID: policy, VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512}
	if kind == androidForkSource {
		shape := hostruntime.AndroidRuntimeShape()
		profile, err := json.Marshal(shape)
		if err != nil {
			t.Fatal(err)
		}
		requalify(t, f.ctx, f.db, "node-a", qualificationtest.Requalification{
			Receipt: `jsonb_set(q.receipt,'{host_generation}',(q.receipt->'host_generation') ||
				jsonb_build_object('runtime_profile',$2::jsonb,'runtime_profile_sha256',$3::text))`,
			Args: []any{string(profile), shape.SHA256()},
		})
		if _, err := f.db.ExecContext(f.ctx, `UPDATE nodes SET capabilities=jsonb_build_object(
			'runtime_profiles',jsonb_build_array($1::text),'runtime_profiles_generation_sha256',reported_generation) WHERE id='node-a'`, shape.SHA256()); err != nil {
			t.Fatal(err)
		}
		capacity = machines.Capacity{VCPUs: 10, MemoryMiB: 20000, DiskMiB: 100000}
		quota.MemoryMiB, quota.DiskMiB = capacity.MemoryMiB, capacity.DiskMiB
		spec = machines.TemplateSpec{Name: "android", Pool: "lab", ArtifactPolicyID: policy,
			VCPUs: shape.VCPUs, MemoryMiB: shape.MemoryMiB, OverheadMiB: shape.OverheadMiB,
			DiskMiB: shape.DiskMiB, SnapshotMiB: shape.SnapshotMiB, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256()}
	}
	if e = s.ConfigureCapacity(f.ctx, p.User.ID, "node-a", capacity); e != nil {
		t.Fatal(e)
	}
	if e = s.ConfigureQuota(f.ctx, p.User.ID, f.project, quota); e != nil {
		t.Fatal(e)
	}
	template, _, e := s.RegisterTemplate(f.ctx, p.User.ID, "terminal-template", spec)
	if e != nil {
		t.Fatal(e)
	}
	m, _, e := s.Create(f.ctx, p.User.ID, f.project, "terminal-machine", template.ID)
	if e != nil {
		t.Fatal(e)
	}
	command, e := s.NextCommand(f.ctx, cert)
	if e != nil || command == nil {
		t.Fatal(e)
	}
	if _, e = s.AckCommand(f.ctx, cert, command.OperationID, command.SHA256()); e != nil {
		t.Fatal(e)
	}
	report := terminalRuntimeReport(*command, "running", true)
	if shape := spec.RuntimeProfile; shape != nil {
		report.Status.RuntimeProfile = shape
		report.Status.RuntimeProfileSHA256 = shape.SHA256()
		report.Status.Evidence.CgroupLimits = map[string]string{
			"memory.max": fmt.Sprint(shape.MemoryBudgetMiB() << 20),
			"cpu.max":    fmt.Sprintf("%d 100000", shape.VCPUs*100000),
			"pids.max":   fmt.Sprint(shape.PidsMax),
		}
	}
	report.ReportKey = strings.Repeat("4", 32)
	if _, _, e = s.ObserveRuntime(f.ctx, cert, report); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	b := terminalrelay.New(ctx)
	t.Cleanup(func() { cancel(); b.Close() })
	f.handler.terminalBroker = b
	f.handler.terminalContext = ctx
	f.handler.terminalSlots = streamlimit.New(terminalStreamCapacity, streamlimit.DefaultShares())
	return f, s, cert, p, m.ID, *command, report, b
}

func coldRestartStatus(t *testing.T, f *eventFixture, method, path, body string) int {
	t.Helper()
	r, e := http.NewRequest(method, f.server.URL+path, strings.NewReader(body))
	if e != nil {
		t.Fatal(e)
	}
	r.Header.Set("Origin", f.server.URL)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", auth.CSRF(f.token))
	r.AddCookie(&http.Cookie{Name: "shapebox-dev", Value: f.token})
	resp, e := http.DefaultClient.Do(r)
	if e != nil {
		t.Fatal(e)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// coldRestartSession follows the dashboard's order for a new shell: create,
// ticket (discovery binds the agent epoch), attach, original open, then the
// connect-time resize as the first mutation, input, and a read.
func coldRestartSession(t *testing.T, f *eventFixture, base, key string, idle time.Duration) (*websocket.Conn, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	var created struct {
		Terminal machines.TerminalSession `json:"terminal"`
	}
	terminalPOST(t, f, base, f.token, `{"key":"`+key+`","open_spec":{"rows":24,"cols":80,"idle_timeout_ms":60000,"max_lifetime_ms":3600000}}`, 202, &created)
	path := base + "/" + created.Terminal.ID
	var issued struct {
		Ticket string `json:"ticket"`
	}
	terminalPOST(t, f, path+"/tickets", f.token, `{"mode":"control"}`, 201, &issued)
	c := terminalBrowser(t, f, path, f.token, issued.Ticket)
	var r guestpty.Result
	if e := terminalRead(ctx, c, &r); e != nil || r.Status != "running" || r.NextSequence != 1 || r.WriterLease != "" {
		t.Fatalf("%s: original open: %+v %v", key, r, e)
	}
	step := func(frame terminalFrame, want uint64) guestpty.Result {
		t.Helper()
		if e := terminalWrite(ctx, c, frame); e != nil {
			t.Fatalf("%s: %s write: %v", key, frame.Op, e)
		}
		var out guestpty.Result
		if e := terminalRead(ctx, c, &out); e != nil {
			t.Fatalf("%s: %s sequence %d: gateway closed the socket: %v", key, frame.Op, frame.Sequence, e)
		}
		if out.Status != "running" || (want != 0 && out.NextSequence != want) {
			t.Fatalf("%s: %s: %+v", key, frame.Op, out)
		}
		return out
	}
	step(terminalFrame{Op: "resize", Sequence: 1, Rows: 30, Cols: 100}, 2)
	if idle > 0 {
		time.Sleep(idle)
	}
	step(terminalFrame{Op: "input", Sequence: 2, Data: []byte("echo " + key + "\r")}, 3)
	out := step(terminalFrame{Op: "read", MaxBytes: 1024}, 0)
	if !strings.Contains(string(out.Data), "echo "+key) {
		t.Fatalf("%s: read %q", key, out.Data)
	}
	return c, created.Terminal.ID
}

// The M3 rerun 8 failure: on generation 2, after a cold stop/start, the first
// post-open mutation of a new dashboard shell was closed by the gateway. This
// drives the same control-plane path across a real stop/start (generation 1 ->
// 2) with a generation-1 terminal still attached at the stop, and a fake guest
// whose agent epoch and sessions are replaced by the cold boot.
func TestTerminalGatewayColdRestartNewShellAcceptsMutations(t *testing.T) {
	f, s, cert, p, machine, first, firstReport, b := coldRestartFixture(t)
	guest := &coldRestartGuest{}
	guest.reboot()
	nodeServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{terminalrelay.Subprotocol}})
		if e != nil {
			return
		}
		b.ServeNode(r.Context(), "node-a", c, func(context.Context) error { return nil })
	}))
	defer nodeServer.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	node, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(nodeServer.URL, "http"), &websocket.DialOptions{Subprotocols: []string{terminalrelay.Subprotocol}})
	if e != nil {
		t.Fatal(e)
	}
	defer node.CloseNow()
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		for {
			q, e := terminalrelay.ReadRequest(ctx, node)
			if e != nil {
				return
			}
			r := terminalrelay.Response{Version: 1, ID: q.ID}
			if q.Discovery != nil {
				r.Discovery = guest.discover(*q.Discovery)
			} else {
				r.PTY = guest.pty(*q.PTY)
			}
			if terminalrelay.WriteResponse(ctx, node, r) != nil {
				return
			}
		}
	}()
	defer func() { node.CloseNow(); cancel(); <-workerDone }()
	base := "/v1/projects/" + f.project + "/machines/" + machine + "/terminals"

	// Generation 1: the `initial` phase's shell stays attached until the stop.
	old, oldID := coldRestartSession(t, f, base, "generation-one", 0)

	stop, _, e := s.Stop(f.ctx, p.User.ID, f.project, machine, "cold-stop")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizeStop(f.ctx, cert, first.OperationID, first.SHA256()); e != nil {
		t.Fatal(e)
	}
	// The stop report is the same incarnation's running report, now stopped.
	stopped := firstReport
	stopped.ReportKey = strings.Repeat("5", 32)
	stoppedAt := time.Now().UTC()
	stopped.ObservedAt = stoppedAt
	stopped.Status.State = "stopped"
	stopped.Status.StoppedAt = &stoppedAt
	stopped.Status.Evidence.CleanupVerified = true
	if _, _, e = s.ObserveRuntime(f.ctx, cert, stopped); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.CompleteStop(f.ctx, cert, machines.StopResult{StopOperationID: stop.OperationID, CommandSHA256: first.SHA256(), Status: stopped.Status}); e != nil {
		t.Fatal(e)
	}
	// The maintenance ticker ends the generation-1 attachment.
	readCtx, done := context.WithTimeout(ctx, 8*time.Second)
	var ended guestpty.Result
	if terminalRead(readCtx, old, &ended) == nil {
		t.Fatal("generation-1 terminal stayed attached after the stop")
	}
	done()

	restarted, _, e := s.Start(f.ctx, p.User.ID, f.project, machine, "cold-start")
	if e != nil || restarted.Generation != 2 {
		t.Fatal(restarted, e)
	}
	next, e := s.NextCommand(f.ctx, cert)
	if e != nil || next == nil || next.OperationID != restarted.CurrentOperationID {
		t.Fatal(next, e)
	}
	if _, e = s.AckCommand(f.ctx, cert, next.OperationID, next.SHA256()); e != nil {
		t.Fatal(e)
	}
	running := terminalRuntimeReport(*next, "running", true)
	running.ReportKey = strings.Repeat("6", 32)
	if _, _, e = s.ObserveRuntime(f.ctx, cert, running); e != nil {
		t.Fatal(e)
	}
	guest.reboot()

	// A generation-1 terminal identity cannot be reattached after the restart.
	if status := coldRestartStatus(t, f, http.MethodPost, base+"/"+oldID+"/tickets", `{"mode":"control"}`); status == 201 {
		t.Fatal("generation-1 terminal ticket issued on generation 2")
	}
	// Generation 2: a new shell, its connect-time resize and input, then one
	// more input after the maintenance ticker has run (5 s authorize, 15 s
	// renewal) on the new attachment.
	c, newID := coldRestartSession(t, f, base, "generation-two", 16*time.Second)
	defer c.CloseNow()
	log := strings.Join(guest.log(), "\n")
	for _, want := range []string{"discover gen=2", "open gen=2 seq=0", "resize gen=2 seq=1", "input gen=2 seq=2"} {
		if !strings.Contains(log, want) {
			t.Fatalf("guest never received %q:\n%s", want, log)
		}
	}

	// The read-only lab payload's SQL reads these same rows.
	since := time.Now().UTC().Add(-10 * time.Minute).Format("2006-01-02 15:04:05")
	until := time.Now().UTC().Add(time.Minute).Format("2006-01-02 15:04:05")
	out := observeTerminalSQL(t, f.db, machine, since, until)
	terminals := out["TERMINALS"]
	if len(terminals) != 2 || terminals[0]["gen"] != "1" || terminals[1]["gen"] != "2" || terminals[0]["terminal"] != oldID[:8] || terminals[1]["terminal"] != newID[:8] {
		t.Fatalf("terminal rows: %v", terminals)
	}
	for _, r := range terminals {
		if r["identity_matches_incarnation"] != "true" || r["agent_epoch"] == "" {
			t.Fatalf("terminal identity: %v", r)
		}
	}
	// Generation 1's attachment is not cleared: its deferred release is refused
	// by the generation-changed identity check, so it only lapses at its expiry.
	// It is inert (no generation-2 path reads it) and is reported, not asserted.
	if terminals[1]["phase"] != "open" || terminals[1]["attached"] != "true" || terminals[1]["idle_input_sequence"] != "2" || terminals[0]["agent_epoch"] == terminals[1]["agent_epoch"] {
		t.Fatalf("terminal state: %v", terminals)
	}
	if n := len(out["INCARNATIONS"]); n != 2 {
		t.Fatalf("incarnations: %v", out["INCARNATIONS"])
	}
	if tickets := out["TICKETS"]; len(tickets) != 2 || tickets[0]["consumed_at"] == "" || tickets[1]["gen"] != "2" {
		t.Fatalf("tickets: %v", tickets)
	}
	if len(out["OBSERVATIONS"]) < 3 || len(out["MACHINE"]) != 1 || out["MACHINE"][0]["generation"] != "2" || len(out["NODE"]) != 1 {
		t.Fatalf("machine, node or observation rows: %v", out)
	}
}

// observeTerminalSQL runs the SQL of scripts/lab/m3_lab02_qga/observe-terminal.sh
// as psql would: one connection, psql variables substituted, \echo sections.
func observeTerminalSQL(t *testing.T, db *sql.DB, machine, since, until string) map[string][]map[string]string {
	t.Helper()
	raw, e := os.ReadFile("../../scripts/lab/m3_lab02_qga/observe-terminal.sh")
	if e != nil {
		t.Fatal(e)
	}
	text := string(raw)
	start := strings.Index(text, "<<'SQL'")
	end := strings.Index(text, "\nSQL\n")
	if start < 0 || end < start {
		t.Fatal("payload SQL block missing")
	}
	body := text[strings.Index(text[start:], "\n")+start+1 : end]
	if !strings.Contains(body, "READ ONLY") {
		t.Fatal("payload SQL is not a read-only transaction")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, e := db.Conn(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	quote := func(v string) string { return "'" + strings.ReplaceAll(v, "'", "''") + "'" }
	out := map[string][]map[string]string{}
	section := ""
	for _, line := range strings.Split(body, "\n") {
		switch {
		case line == "" || strings.HasPrefix(line, "\\pset"):
		case strings.HasPrefix(line, "\\echo ==="):
			section = strings.TrimPrefix(line, "\\echo ===")
		case strings.HasPrefix(line, "SELECT"):
			q := strings.NewReplacer(":'machine'", quote(machine), ":'since'", quote(since), ":'until'", quote(until)).Replace(line)
			rows, e := conn.QueryContext(ctx, q)
			if e != nil {
				t.Fatalf("%s: %v", section, e)
			}
			cols, _ := rows.Columns()
			for rows.Next() {
				values := make([]sql.NullString, len(cols))
				ptrs := make([]any, len(cols))
				for i := range values {
					ptrs[i] = &values[i]
				}
				if e = rows.Scan(ptrs...); e != nil {
					t.Fatal(e)
				}
				r := map[string]string{}
				for i, c := range cols {
					r[c] = values[i].String
					if c == "identity_matches_incarnation" || c == "attached" {
						r[c] = map[string]string{"true": "true", "t": "true", "false": "false", "f": "false"}[values[i].String]
					}
				}
				out[section] = append(out[section], r)
			}
			if e = rows.Err(); e != nil {
				t.Fatal(e)
			}
			rows.Close()
		default:
			if strings.HasPrefix(line, "\\") {
				t.Fatalf("unexpected psql command %q", line)
			}
			if _, e = conn.ExecContext(ctx, line); e != nil {
				t.Fatalf("%q: %v", line, e)
			}
		}
	}
	return out
}
