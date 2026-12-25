//go:build integration

package httpapi

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestpty"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/streamlimit"
	"github.com/shapehost/shapebox/internal/terminalrelay"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func terminalQualifiedNode(t *testing.T, db *sql.DB, ctx context.Context, node, qid, fingerprint, manifest string) {
	t.Helper()
	qualifiedNodeAt(t, db, ctx, node, qid, fingerprint, manifest, strings.Repeat("d", 64), strings.Repeat("e", 64))
}

// qualifiedNodeAt is terminalQualifiedNode at the given reported generation,
// with the given accepted receipt digest (the cross-node matrix binds them to
// a valid qualification provenance, SEC-63).
func qualifiedNodeAt(t *testing.T, db *sql.DB, ctx context.Context, node, qid, fingerprint, manifest, generation, receiptSHA string) {
	t.Helper()
	if _, e := db.ExecContext(ctx, `INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after,last_sequence,last_heartbeat_at,capabilities,reported_generation,qualification_epoch) VALUES($1,'lab',$1,decode(repeat($2,32),'hex'),clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour',1,clock_timestamp(),'{}',$3,1)`, node, fingerprint, generation); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256,receipt_sha256,receipt,accepted_at,valid_until) VALUES($1,$2,$1,1,$4,$5,jsonb_build_object('host_generation',jsonb_build_object('preflight_policy_sha256',repeat('f',64),'artifacts',$3::jsonb),'evidence',jsonb_build_object('storage',jsonb_build_object('mode','xfs_reflink_v1','probe_bytes',1048576,'clone_verified',true,'independent_writes',true,'reopened_verified',true,'root_image_cloned',true,'data_image_cloned',true,'source_images_unchanged',true))),clock_timestamp(),clock_timestamp()+interval '15 minutes')`, qid, node, manifest, generation, receiptSHA); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET qualification_id=$2,qualification_valid_until=clock_timestamp()+interval '15 minutes' WHERE id=$1`, node, qid); e != nil {
		t.Fatal(e)
	}
	var state string
	if e := db.QueryRowContext(ctx, `SELECT state FROM node_inventory WHERE id=$1`, node).Scan(&state); e != nil || state != "Ready" {
		t.Fatal("fixture is not Ready", state, e)
	}
}

func terminalNodeCert(t *testing.T, db *sql.DB, ctx context.Context, node string) *x509.Certificate {
	t.Helper()
	return terminalNodeIdentity(t, db, ctx, node).Leaf
}
func terminalNodeIdentity(t *testing.T, db *sql.DB, ctx context.Context, node string) tls.Certificate {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	der, e := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	cert, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	hash := sha256.Sum256(der)
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET cert_fingerprint=$2,cert_serial=$3 WHERE id=$1`, node, hash[:], cert.SerialNumber.String()); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `INSERT INTO node_certificates(fingerprint,node_id,serial,certificate_pem,not_before,not_after,status) VALUES($1,$2,$3,$4,$5,$6,'active')`, hash[:], node, cert.SerialNumber.String(), der, cert.NotBefore, cert.NotAfter); e != nil {
		t.Fatal(e)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}
}
func terminalRuntimeReport(c machines.Command, state string, proof bool) machines.RuntimeObservation {
	started := time.Now().UTC().Add(-time.Minute)
	boot := "01234567-89ab-cdef-0123-456789abcdef"
	s := hostruntime.PersistentStatus{Version: 1, Scope: "persistent_linux_runtime", OperationID: c.OperationID, CommandSHA256: c.SHA256(), ProfileSHA256: strings.Repeat("a", 64), NetworkMode: "isolated_no_nic", State: state, StartedAt: started}
	if proof {
		s.GuestBootID = boot
		s.Evidence = hostruntime.Evidence{GuestReady: true, BlockProbeVerified: true, GuestBootID: boot, VMState: "Running", RuntimeUID: 61001, SeccompMode: 2, CgroupVerified: true, NetworkNamespaceVerified: true, ChrootVerified: true, CgroupLimits: map[string]string{"memory.max": "805306368", "cpu.max": "100000 100000", "pids.max": "64"}}
	}
	if state == "stopped" {
		stop := started.Add(30 * time.Second)
		s.StoppedAt = &stop
		s.Evidence.CleanupVerified = true
	}
	return machines.RuntimeObservation{ReportKey: strings.Repeat("3", 32), OperationID: c.OperationID, CommandSHA256: c.SHA256(), ObservedAt: time.Now().UTC(), Status: s}
}
func terminalRunningFixture(t *testing.T) (*eventFixture, string, *terminalrelay.Broker) {
	t.Helper()
	return terminalRunningOn(t, newEventFixture(t))
}
func terminalRunningOn(t *testing.T, f *eventFixture) (*eventFixture, string, *terminalrelay.Broker) {
	t.Helper()
	f, m, b, _ := terminalRunningWithIdentity(t, f)
	return f, m, b
}
func terminalRunningWithIdentity(t *testing.T, f *eventFixture) (*eventFixture, string, *terminalrelay.Broker, tls.Certificate) {
	t.Helper()
	p, e := f.service.Authenticate(f.ctx, f.token)
	if e != nil {
		t.Fatal(e)
	}
	manifest := map[string]string{"architecture": "amd64", "helper": strings.Repeat("1", 64), "firecracker": strings.Repeat("2", 64), "jailer": strings.Repeat("3", 64), "kernel": strings.Repeat("4", 64), "rootfs": strings.Repeat("5", 64), "data_disk": strings.Repeat("6", 64)}
	raw, _ := json.Marshal(manifest)
	policy := strings.Repeat("c", 32)
	if _, e = f.db.ExecContext(f.ctx, `INSERT INTO node_artifact_policies(id,issuer_user_id,request_key,pool,manifest,manifest_sha256) VALUES($1,$2,$1,'lab',$3,repeat('e',64))`, policy, p.User.ID, string(raw)); e != nil {
		t.Fatal(e)
	}
	terminalQualifiedNode(t, f.db, f.ctx, "node-a", strings.Repeat("a", 32), "aa", string(raw))
	identity := terminalNodeIdentity(t, f.db, f.ctx, "node-a")
	cert := identity.Leaf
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
	if e = s.ConfigureCapacity(f.ctx, p.User.ID, "node-a", machines.Capacity{VCPUs: 4, MemoryMiB: 1536, DiskMiB: 1536}); e != nil {
		t.Fatal(e)
	}
	if e = s.ConfigureQuota(f.ctx, p.User.ID, f.project, machines.Quota{Pool: "lab", Machines: 4, VCPUs: 10, MemoryMiB: 10000, DiskMiB: 10000}); e != nil {
		t.Fatal(e)
	}
	template, _, e := s.RegisterTemplate(f.ctx, p.User.ID, "terminal-template", machines.TemplateSpec{Name: "terminal", Pool: "lab", ArtifactPolicyID: policy, VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512})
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
	if _, _, e = s.ObserveRuntime(f.ctx, cert, terminalRuntimeReport(*command, "running", true)); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	b := terminalrelay.New(ctx)
	t.Cleanup(func() { cancel(); b.Close() })
	f.handler.terminalBroker = b
	f.handler.terminalContext = ctx
	f.handler.terminalSlots = streamlimit.New(terminalStreamCapacity, streamlimit.DefaultShares())
	return f, m.ID, b, identity
}
func terminalPOST(t *testing.T, f *eventFixture, path, token, body string, want int, out any) {
	t.Helper()
	r, e := http.NewRequest(http.MethodPost, f.server.URL+path, strings.NewReader(body))
	if e != nil {
		t.Fatal(e)
	}
	r.Header.Set("Origin", f.server.URL)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", auth.CSRF(token))
	r.AddCookie(&http.Cookie{Name: "shapebox-dev", Value: token})
	resp, e := http.DefaultClient.Do(r)
	if e != nil {
		t.Fatal(e)
	}
	defer resp.Body.Close()
	if resp.StatusCode != want {
		t.Fatalf("status %d want %d", resp.StatusCode, want)
	}
	if out != nil {
		if e = json.NewDecoder(resp.Body).Decode(out); e != nil {
			t.Fatal(e)
		}
	}
}
func terminalBrowser(t *testing.T, f *eventFixture, path, token, ticket string) *websocket.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	headers := http.Header{"Origin": []string{f.server.URL}, "Cookie": []string{"shapebox-dev=" + token}}
	c, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(f.server.URL, "http")+path+"/attach", &websocket.DialOptions{HTTPHeader: headers, Subprotocols: []string{terminalProtocol}})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.CloseNow() })
	if e = terminalWrite(ctx, c, map[string]string{"ticket": ticket}); e != nil {
		t.Fatal(e)
	}
	return c
}
func terminalGatewayFixture(t *testing.T) (*eventFixture, string, context.Context, *atomic.Int64, *atomic.Bool) {
	t.Helper()
	return terminalGatewayWithGate(t, "", nil)
}

func terminalGatewayWithGate(t *testing.T, op string, gate func(context.Context)) (*eventFixture, string, context.Context, *atomic.Int64, *atomic.Bool) {
	t.Helper()
	f, machine, b := terminalRunningFixture(t)
	var exchanges atomic.Int64
	var unknownNext atomic.Bool
	nodeServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{terminalrelay.Subprotocol}})
		if e != nil {
			return
		}
		b.ServeNode(r.Context(), "node-a", c, func(context.Context) error { return nil })
	}))
	t.Cleanup(nodeServer.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	t.Cleanup(cancel)
	node, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(nodeServer.URL, "http"), &websocket.DialOptions{Subprotocols: []string{terminalrelay.Subprotocol}})
	if e != nil {
		t.Fatal(e)
	}

	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		for {
			q, e := terminalrelay.ReadRequest(ctx, node)
			if e != nil {
				return
			}
			exchanges.Add(1)
			r := terminalrelay.Response{Version: 1, ID: q.ID}
			if q.PTY != nil && (q.PTY.Op == "input" || q.PTY.Op == "open") && unknownNext.Swap(false) {
				hash, _ := q.PTY.SHA256()
				r.PTY = &guestpty.Result{Version: 1, SessionID: q.PTY.Identity.SessionID, AgentEpoch: q.PTY.Identity.AgentEpoch, RequestSHA256: hash, Status: "unknown", ErrorCode: "outcome_unknown"}
				if terminalrelay.WriteResponse(ctx, node, r) != nil {
					return
				}
				continue
			}
			if q.Discovery != nil {
				hash, _ := q.Discovery.SHA256()
				r.Discovery = &guestpty.DiscoveryResult{Version: 1, RequestSHA256: hash, AgentEpoch: strings.Repeat("e", 32), Capability: guestpty.Capability}
			} else {
				hash, _ := q.PTY.SHA256()
				r.PTY = &guestpty.Result{Version: 1, SessionID: q.PTY.Identity.SessionID, AgentEpoch: q.PTY.Identity.AgentEpoch, RequestSHA256: hash, Status: "running", Rows: 24, Cols: 80}
				if q.PTY.Op == "open" {
					r.PTY.WriterLease = strings.Repeat("f", 32)
					r.PTY.NextSequence = 1
				}
				if q.PTY.Op == "input" || q.PTY.Op == "resize" {
					r.PTY.NextSequence = q.PTY.Sequence + 1
				}
				if q.PTY.Op == "resize" {
					r.PTY.Rows, r.PTY.Cols = q.PTY.Rows, q.PTY.Cols
				}
				if gate != nil && q.PTY.Op == op {
					gate(ctx)
				}
				if q.PTY.Op == "read" {
					r.PTY.Data = []byte("private-terminal-output")
					r.PTY.NextOffset = q.PTY.Cursor + uint64(len(r.PTY.Data))
				}
			}
			if terminalrelay.WriteResponse(ctx, node, r) != nil {
				return
			}
		}
	}()
	t.Cleanup(func() { node.CloseNow(); cancel(); <-workerDone })
	return f, machine, ctx, &exchanges, &unknownNext
}

func TestTerminalGatewayTicketAttachReconnectAndRevocation(t *testing.T) {
	f, machine, ctx, exchanges, unknownNext := terminalGatewayFixture(t)
	base := "/v1/projects/" + f.project + "/machines/" + machine + "/terminals"
	var created struct {
		Terminal machines.TerminalSession `json:"terminal"`
	}
	terminalPOST(t, f, base, f.token, `{"key":"gateway","open_spec":{"rows":24,"cols":80,"idle_timeout_ms":60000,"max_lifetime_ms":120000}}`, 202, &created)
	path := base + "/" + created.Terminal.ID
	ticket := func() string {
		var out struct {
			Ticket string `json:"ticket"`
		}
		terminalPOST(t, f, path+"/tickets", f.token, `{"mode":"control"}`, 201, &out)
		return out.Ticket
	}
	other, e := f.service.Login(ctx, "events-http@example.test", "long HTTP events password")
	if e != nil {
		t.Fatal(e)
	}
	terminalPOST(t, f, path+"/tickets", other.SessionToken, `{"mode":"control"}`, 403, nil)
	actor, e := f.service.Authenticate(ctx, f.token)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.db.ExecContext(ctx, `UPDATE project_memberships SET role='viewer' WHERE project_id=$1 AND user_id=$2`, f.project, actor.User.ID); e != nil {
		t.Fatal(e)
	}
	terminalPOST(t, f, path+"/tickets", f.token, `{"mode":"control"}`, 403, nil)
	if _, e = f.db.ExecContext(ctx, `UPDATE project_memberships SET role='owner' WHERE project_id=$1 AND user_id=$2`, f.project, actor.User.ID); e != nil {
		t.Fatal(e)
	}
	var second struct {
		Terminal machines.TerminalSession `json:"terminal"`
	}
	terminalPOST(t, f, base, f.token, `{"key":"other-path","open_spec":{"rows":24,"cols":80,"idle_timeout_ms":60000,"max_lifetime_ms":120000}}`, 202, &second)
	one := ticket()
	wrongPath := terminalBrowser(t, f, base+"/"+second.Terminal.ID, f.token, one)
	var rejected guestpty.Result
	if terminalRead(ctx, wrongPath, &rejected) == nil {
		t.Fatal("wrong-path ticket accepted")
	}
	wrongPath.CloseNow()
	c := terminalBrowser(t, f, path, f.token, one)
	var opened guestpty.Result
	if e = terminalRead(ctx, c, &opened); e != nil || opened.Status != "running" || opened.WriterLease != "" || opened.NextSequence != 1 {
		t.Fatal("private open response", e)
	}
	replay := terminalBrowser(t, f, path, f.token, one)
	if terminalRead(ctx, replay, &opened) == nil {
		t.Fatal("ticket replay accepted")
	}
	replay.CloseNow()
	if e = terminalWrite(ctx, c, terminalFrame{Op: "read", MaxBytes: 128}); e != nil {
		t.Fatal(e)
	}
	var output guestpty.Result
	if e = terminalRead(ctx, c, &output); e != nil || string(output.Data) != "private-terminal-output" || output.WriterLease != "" {
		t.Fatal("read relay", e)
	}
	c.CloseNow()
	p, e := f.service.Authenticate(ctx, f.token)
	if e != nil {
		t.Fatal(e)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		r, e := f.handler.machines.GetTerminal(ctx, p, f.project, machine, created.Terminal.ID)
		if e != nil {
			t.Fatal(e)
		}
		if r.AttachmentID == "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("disconnect did not release attachment")
		}
		time.Sleep(10 * time.Millisecond)
	}
	c = terminalBrowser(t, f, path, f.token, ticket())
	if e = terminalRead(ctx, c, &opened); e != nil || opened.WriterLease != "" {
		t.Fatal("same OpenID reconnect", e)
	}
	unknownNext.Store(true)
	if e = terminalWrite(ctx, c, terminalFrame{Op: "input", Sequence: 1, Data: []byte("uncertain input")}); e != nil {
		t.Fatal(e)
	}
	output = guestpty.Result{}
	if e = terminalRead(ctx, c, &output); e != nil || output.Status != "unknown" || output.ErrorCode != "outcome_unknown" || len(output.Data) != 0 || output.WriterLease != "" {
		t.Fatal("typed unknown result lost or leaked", e)
	}
	if terminalRead(ctx, c, &output) == nil {
		t.Fatal("unknown mutation socket remained usable")
	}
	deadline = time.Now().Add(2 * time.Second)
	for {
		r, e := f.handler.machines.GetTerminal(ctx, p, f.project, machine, created.Terminal.ID)
		if e != nil {
			t.Fatal(e)
		}
		if r.AttachmentID == "" {
			if r.Phase != "uncertain" {
				t.Fatal("ambiguous mutation left phase", r.Phase)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("unknown mutation attachment retained")
		}
		time.Sleep(10 * time.Millisecond)
	}
	c = terminalBrowser(t, f, path, f.token, ticket())
	if e = terminalRead(ctx, c, &opened); e != nil {
		t.Fatal("uncertain exact-open recovery", e)
	}
	before := exchanges.Load()
	if e = f.service.Logout(ctx, f.token); e != nil {
		t.Fatal(e)
	}
	_ = terminalWrite(ctx, c, terminalFrame{Op: "read", MaxBytes: 128})
	if terminalRead(ctx, c, &output) == nil {
		t.Fatal("revoked session received output")
	}
	if exchanges.Load() != before {
		t.Fatal("revoked request dispatched to node")
	}
}

func TestTerminalGatewayInitialEndedProofAndUnconfirmedBoundaries(t *testing.T) {
	for _, mode := range []string{"closed", "exited", "unknown", "wrong_epoch"} {
		t.Run(mode, func(t *testing.T) {
			f, machine, b := terminalRunningFixture(t)
			p, e := f.service.Authenticate(f.ctx, f.token)
			if e != nil {
				t.Fatal(e)
			}
			rec, _, e := f.handler.machines.CreateTerminal(f.ctx, p, f.project, machine, "ended-proof", guestpty.OpenSpec{Rows: 24, Cols: 80, IdleTimeoutMS: 60000, MaxLifetimeMS: 120000})
			if e != nil {
				t.Fatal(e)
			}
			rec, e = f.handler.machines.BindTerminalEpoch(f.ctx, p, f.project, machine, rec.ID, strings.Repeat("e", 32))
			if e != nil {
				t.Fatal(e)
			}
			original, e := rec.OpenRequest()
			if e != nil {
				t.Fatal(e)
			}
			originalHash, _ := original.SHA256()
			rec, e = f.handler.machines.RecordTerminalPhase(f.ctx, p, f.project, machine, rec.ID, "opening", "open", rec.Revision, &guestpty.Result{Version: 1, SessionID: rec.ID, AgentEpoch: rec.AgentEpoch, RequestSHA256: originalHash, Status: "running", WriterLease: strings.Repeat("f", 32), NextSequence: 1})
			if e != nil {
				t.Fatal(e)
			}
			// Use the real broker transport with one correlated original-open reply.
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{terminalrelay.Subprotocol}})
				if e == nil {
					b.ServeNode(r.Context(), "node-a", c, func(context.Context) error { return nil })
				}
			}))
			defer server.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			node, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http"), &websocket.DialOptions{Subprotocols: []string{terminalrelay.Subprotocol}})
			if e != nil {
				t.Fatal(e)
			}
			defer node.CloseNow()
			done := make(chan struct{})
			var requests atomic.Int64
			go func() {
				defer close(done)
				q, e := terminalrelay.ReadRequest(ctx, node)
				if e != nil {
					return
				}
				requests.Add(1)
				if q.PTY == nil || q.PTY.Op != "open" {
					return
				}
				hash, _ := q.PTY.SHA256()
				proof := guestpty.Result{Version: 1, SessionID: rec.ID, AgentEpoch: rec.AgentEpoch, RequestSHA256: hash, Status: "closed", Closed: true, NextSequence: 3, Rows: 24, Cols: 80}
				switch mode {
				case "exited":
					code := 17
					proof.Status = "exited"
					proof.ExitCode = &code
				case "unknown":
					proof = guestpty.Result{Version: 1, SessionID: rec.ID, AgentEpoch: rec.AgentEpoch, RequestSHA256: hash, Status: "unknown", ErrorCode: "outcome_unknown"}
				case "wrong_epoch":
					proof.AgentEpoch = strings.Repeat("a", 32)
				}
				_ = terminalrelay.WriteResponse(ctx, node, terminalrelay.Response{Version: 1, ID: q.ID, PTY: &proof})
			}()
			defer func() { node.CloseNow(); cancel(); <-done }()
			path := "/v1/projects/" + f.project + "/machines/" + machine + "/terminals/" + rec.ID
			var issued struct {
				Ticket string `json:"ticket"`
			}
			terminalPOST(t, f, path+"/tickets", f.token, `{"mode":"control"}`, 201, &issued)
			browser := terminalBrowser(t, f, path, f.token, issued.Ticket)
			var result guestpty.Result
			e = terminalRead(ctx, browser, &result)
			confirmed := mode == "closed" || mode == "exited"
			if confirmed {
				if e != nil || result.Status != mode || result.WriterLease != "" || len(result.Data) != 0 {
					t.Fatal("ended proof not forwarded privately", e)
				}
				if mode == "exited" && (result.ExitCode == nil || *result.ExitCode != 17) {
					t.Fatal("exit status lost")
				}
			} else if e == nil {
				t.Fatal("unconfirmed result exposed as ended")
			}
			// Wait for handler cleanup so both metadata and no-extra-dispatch assertions
			// refer to the completed attachment lifecycle.
			browser.CloseNow()
			deadline := time.Now().Add(2 * time.Second)
			var final machines.TerminalSession
			for {
				final, e = f.handler.machines.GetTerminal(ctx, p, f.project, machine, rec.ID)
				if e != nil {
					t.Fatal(e)
				}
				if final.AttachmentID == "" {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("attachment not released")
				}
				time.Sleep(10 * time.Millisecond)
			}
			if confirmed && final.Phase != "closed" {
				t.Fatal("confirmed end not recorded", final.Phase)
			}
			if !confirmed && final.Phase == "closed" {
				t.Fatal("unconfirmed end closed metadata")
			}
			if requests.Load() != 1 {
				t.Fatal("unexpected replacement or replay", requests.Load())
			}
			var count int
			if e = f.db.QueryRowContext(ctx, `SELECT count(*) FROM terminal_sessions WHERE machine_id=$1`, machine).Scan(&count); e != nil || count != 1 {
				t.Fatal("replacement metadata created", count, e)
			}
		})
	}
}

func TestTerminalGatewayNaturalEndDrainsOutputBeforeClosingMetadata(t *testing.T) {
	t.Run("complete", func(t *testing.T) { terminalNaturalEndDrain(t, 0) })
	t.Run("expired prefix", func(t *testing.T) { terminalNaturalEndDrain(t, 20) })
}

func terminalNaturalEndDrain(t *testing.T, first uint64) {
	t.Helper()
	f, machine, b := terminalRunningFixture(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{terminalrelay.Subprotocol}})
		if e == nil {
			b.ServeNode(r.Context(), "node-a", c, func(context.Context) error { return nil })
		}
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	node, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http"), &websocket.DialOptions{Subprotocols: []string{terminalrelay.Subprotocol}})
	if e != nil {
		t.Fatal(e)
	}
	defer node.CloseNow()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			q, e := terminalrelay.ReadRequest(ctx, node)
			if e != nil {
				return
			}
			r := terminalrelay.Response{Version: 1, ID: q.ID}
			if q.Discovery != nil {
				hash, _ := q.Discovery.SHA256()
				r.Discovery = &guestpty.DiscoveryResult{Version: 1, RequestSHA256: hash, AgentEpoch: strings.Repeat("e", 32), Capability: guestpty.Capability}
			} else {
				hash, _ := q.PTY.SHA256()
				r.PTY = &guestpty.Result{Version: 1, SessionID: q.PTY.Identity.SessionID, AgentEpoch: q.PTY.Identity.AgentEpoch, RequestSHA256: hash, Status: "running", NextSequence: 1}
				if q.PTY.Op == "open" {
					r.PTY.WriterLease = strings.Repeat("f", 32)
				} else if q.PTY.Op == "read" {
					exit := 0
					r.PTY.Status = "exited"
					r.PTY.ExitCode = &exit
					r.PTY.Closed = true
					r.PTY.FirstOffset = first
					r.PTY.NextOffset = first + 3
					if q.PTY.Cursor < first {
						r.PTY.Status = "gap"
						r.PTY.ErrorCode = "output_gap"
						r.PTY.ExitCode = nil
						r.PTY.NextOffset = first
					} else if q.PTY.Cursor == first {
						r.PTY.Data = []byte("end")
					}
				}
			}
			if terminalrelay.WriteResponse(ctx, node, r) != nil {
				return
			}
		}
	}()
	defer func() { node.CloseNow(); cancel(); <-done }()
	base := "/v1/projects/" + f.project + "/machines/" + machine + "/terminals"
	var created struct {
		Terminal machines.TerminalSession `json:"terminal"`
	}
	terminalPOST(t, f, base, f.token, `{"key":"natural-end","open_spec":{"rows":24,"cols":80,"idle_timeout_ms":60000,"max_lifetime_ms":120000}}`, 202, &created)
	path := base + "/" + created.Terminal.ID
	var issued struct {
		Ticket string `json:"ticket"`
	}
	terminalPOST(t, f, path+"/tickets", f.token, `{"mode":"control"}`, 201, &issued)
	browser := terminalBrowser(t, f, path, f.token, issued.Ticket)
	var result guestpty.Result
	result = guestpty.Result{}
	if e = terminalRead(ctx, browser, &result); e != nil {
		t.Fatal(e)
	}
	if e = terminalWrite(ctx, browser, terminalFrame{Op: "read", MaxBytes: 128}); e != nil {
		t.Fatal(e)
	}
	if first > 0 {
		result = guestpty.Result{}
		if err := terminalRead(ctx, browser, &result); err != nil || result.Status != "gap" || result.ErrorCode != "output_gap" || !result.Closed || result.ExitCode != nil || result.FirstOffset != first || result.NextOffset != first || len(result.Data) != 0 {
			t.Fatal("closed output gap missing", err)
		}
		if err := terminalWrite(ctx, browser, terminalFrame{Op: "read", Cursor: first, MaxBytes: 128}); err != nil {
			t.Fatal(err)
		}
	}
	result = guestpty.Result{}
	if e = terminalRead(ctx, browser, &result); e != nil || result.Status != "exited" || string(result.Data) != "end" {
		t.Fatal("retained output missing", e)
	}
	p, e := f.service.Authenticate(ctx, f.token)
	if e != nil {
		t.Fatal(e)
	}
	rec, e := f.handler.machines.GetTerminal(ctx, p, f.project, machine, created.Terminal.ID)
	if e != nil || rec.Phase != "open" || rec.AttachmentID == "" {
		t.Fatal("closed before output drain", e)
	}
	if e = terminalWrite(ctx, browser, terminalFrame{Op: "read", Cursor: first + 3, MaxBytes: 128}); e != nil {
		t.Fatal(e)
	}
	result = guestpty.Result{}
	if e = terminalRead(ctx, browser, &result); e != nil || result.Status != "exited" || len(result.Data) != 0 {
		t.Fatal("end proof missing", e)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		rec, e = f.handler.machines.GetTerminal(ctx, p, f.project, machine, created.Terminal.ID)
		if e != nil {
			t.Fatal(e)
		}
		if rec.Phase == "closed" && rec.AttachmentID == "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("natural end retained live quota")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// An abrupt browser disconnect cannot release the old attachment while the
// gateway is still waiting for its in-flight read. Two busy responses keep
// both tickets live, even when the previous attachment then goes away.
func TestTerminalGatewayEarlyReconnectDuringRead(t *testing.T) {
	earlyReconnectDuringRead(t, false)
}

// One busy ticket leaves room to reattach. An unknown original-open
// response must allow explicit recovery without replacing the shell.
func TestTerminalGatewayEarlyReconnectUnknownOpen(t *testing.T) {
	earlyReconnectDuringRead(t, true)
}

func earlyReconnectDuringRead(t *testing.T, unknownOpen bool) {
	t.Helper()
	reading, release := make(chan struct{}), make(chan struct{})
	f, machine, ctx, exchanges, unknownNext := terminalGatewayWithGate(t, "read", func(ctx context.Context) {
		close(reading)
		select {
		case <-release:
		case <-ctx.Done():
		}
	})
	base := "/v1/projects/" + f.project + "/machines/" + machine + "/terminals"
	var created struct {
		Terminal machines.TerminalSession `json:"terminal"`
	}
	terminalPOST(t, f, base, f.token, `{"key":"reconnect","open_spec":{"rows":24,"cols":80,"idle_timeout_ms":60000,"max_lifetime_ms":120000}}`, 202, &created)
	id := created.Terminal.ID
	path := base + "/" + id
	attach := func() *websocket.Conn {
		t.Helper()
		var issue struct {
			Ticket string `json:"ticket"`
		}
		terminalPOST(t, f, path+"/tickets", f.token, `{"mode":"control"}`, 201, &issue)
		return terminalBrowser(t, f, path, f.token, issue.Ticket)
	}
	first := attach()
	defer first.CloseNow()
	var opened guestpty.Result
	if err := terminalRead(ctx, first, &opened); err != nil || opened.Status != "running" {
		t.Fatal("first open", err)
	}
	if err := terminalWrite(ctx, first, terminalFrame{Op: "read", MaxBytes: 128}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-reading:
	case <-ctx.Done():
		t.Fatal("read not dispatched")
	}
	before := exchanges.Load()
	first.CloseNow()
	attempts := 2
	if unknownOpen {
		attempts = 1
	}
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt == 1 {
			time.Sleep(3 * time.Second)
		} // dashboard's one automatic retry
		early := attach()
		wantClose(t, readClose(t, early), closeAttachmentBusy)
		early.CloseNow()
	}
	close(release)
	if exchanges.Load() != before {
		t.Fatal("busy reconnect dispatched guest work")
	}
	waitDetached := func(want string) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for {
			var detached bool
			var phase string
			if err := f.db.QueryRowContext(ctx, `SELECT attachment_id IS NULL,phase FROM terminal_sessions WHERE id=$1`, id).Scan(&detached, &phase); err != nil {
				t.Fatal(err)
			}
			if detached {
				if phase != want {
					t.Fatalf("detached terminal phase %s, want %s", phase, want)
				}
				return
			}
			if time.Now().After(deadline) {
				t.Fatal("terminal retained attachment", phase)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	waitDetached("open")
	if unknownOpen {
		unknownNext.Store(true)
		uncertain := attach()
		// An unknown open must close before exposing any PTY frame.
		var closed websocket.CloseError
		if _, _, err := uncertain.Read(ctx); !errors.As(err, &closed) {
			t.Fatal("expected a close as the first response to an unknown open", err)
		}
		wantClose(t, closed, closeSessionUnavailable)
		uncertain.CloseNow()
		waitDetached("uncertain")
		if unknownNext.Load() || exchanges.Load() != before+1 {
			t.Fatal("expected one uncertain open and no automatic replay")
		}
		before++
	} else {
		var refusal struct {
			Error string `json:"error"`
		}
		terminalPOST(t, f, path+"/tickets", f.token, `{"mode":"control"}`, 409, &refusal)
		if refusal.Error != "quota_exceeded" {
			t.Fatal("ticket limit", refusal.Error)
		}
		// Age the two outstanding tickets without advancing the guest clock.
		result, err := f.db.ExecContext(ctx, `UPDATE terminal_tickets SET issued_at=issued_at-interval '2 minutes',expires_at=expires_at-interval '2 minutes' WHERE terminal_id=$1 AND consumed_at IS NULL`, id)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := result.RowsAffected(); err != nil || n != 2 {
			t.Fatal("unused tickets", n, err)
		}
	}
	retry := attach()
	defer retry.CloseNow()
	var resumed guestpty.Result
	if err := terminalRead(ctx, retry, &resumed); err != nil || resumed.Status != "running" || resumed.WriterLease != "" || resumed.RequestSHA256 != opened.RequestSHA256 || resumed.SessionID != id || resumed.AgentEpoch != opened.AgentEpoch || resumed.NextSequence != opened.NextSequence || exchanges.Load() != before+1 {
		t.Fatal("original open retry", err)
	}
	var attached bool
	if err := f.db.QueryRowContext(ctx, `SELECT phase='open' AND attachment_id IS NOT NULL FROM terminal_sessions WHERE id=$1`, id).Scan(&attached); err != nil || !attached {
		t.Fatal("recovered terminal not attached and open", err)
	}
}
