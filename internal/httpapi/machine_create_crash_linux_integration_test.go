//go:build integration && linux

package httpapi

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/nodepki"
)

// Stop the actual TLS service at the audit head after staging all five
// admission writes. PostgreSQL stays up. No runtime or node agent runs.
func TestMachineCreateControlPlaneCrash(t *testing.T) {
	bin := os.Getenv("SHAPEBOX_TEST_CREATE_CONTROL_PLANE")
	if bin == "" {
		t.Skip("supply a locally built Linux control plane")
	}
	db, ctx, cfg, client, write := restartProcessFixture(t, bin)
	ca, caKey, err := nodepki.CreateCA(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cfg.NodeCACertFile, cfg.NodeCAKeyFile = write("node-ca.pem", ca), write("node-ca.key", caKey)
	raw, err := json.Marshal(cfg)
	if err != nil || cfg.Validate() != nil {
		t.Fatal("control-plane configuration")
	}
	path := write("config.json", raw)
	start := func() *exec.Cmd { return restartProcess(t, ctx, bin, path, client, cfg.ExternalOrigin+"/healthz") }
	kill := func(cmd *exec.Cmd) {
		t.Helper()
		if cmd.Process.Kill() != nil || cmd.Wait() == nil || cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
			t.Fatal("child did not exit on SIGKILL")
		}
	}
	service := auth.NewService(db)
	bootstrap, err := auth.GenerateToken()
	if err != nil || service.IssueBootstrap(ctx, bootstrap, time.Minute) != nil {
		t.Fatal("issue bootstrap")
	}
	login, err := service.RedeemBootstrap(ctx, bootstrap, "create@example.test", rand.Text(), "Create")
	if err != nil {
		t.Fatal(err)
	}
	projects, err := service.Projects(ctx, login.SessionToken)
	if err != nil || len(projects) != 1 {
		t.Fatal("fixture project", err)
	}
	project, actor := projects[0].ID, login.User.ID
	first := start()
	manifest, _ := json.Marshal(map[string]string{"architecture": "amd64", "helper": strings.Repeat("1", 64), "firecracker": strings.Repeat("2", 64), "jailer": strings.Repeat("3", 64), "kernel": strings.Repeat("4", 64), "rootfs": strings.Repeat("5", 64), "data_disk": strings.Repeat("6", 64)})
	policy := strings.Repeat("c", 32)
	if _, err = db.ExecContext(ctx, `INSERT INTO node_artifact_policies(id,issuer_user_id,request_key,pool,manifest,manifest_sha256) VALUES($1,$2,$1,'lab',$3,repeat('e',64))`, policy, actor, string(manifest)); err != nil {
		t.Fatal(err)
	}
	terminalQualifiedNode(t, db, ctx, "node-a", strings.Repeat("a", 32), "aa", string(manifest))
	// Install a fixture identity against the qualified row. Use a separate
	// connection pool so browser requests never present a node certificate.
	issuer, err := nodepki.LoadIssuer(ca, caKey)
	if err != nil {
		t.Fatal(err)
	}
	key, request, err := nodepki.GenerateAgentCSR()
	if err != nil {
		t.Fatal(err)
	}
	csr, err := nodepki.ParseCSR(request)
	if err != nil {
		t.Fatal(err)
	}
	cert, _, err := issuer.Issue(csr, "node-a", "lab")
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := sha256.Sum256(leaf.Raw)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("fixture CA")
	}
	caCert, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil || len(caCert) != 1 || len(caCert[0]) != 2 {
		t.Fatal("fixture node chain", err)
	}
	issuerHash := sha256.Sum256(caCert[0][1].Raw)
	if _, err = db.ExecContext(ctx, `UPDATE nodes SET cert_fingerprint=$1,cert_serial=$2,cert_not_before=$3,cert_not_after=$4 WHERE id='node-a'`, fingerprint[:], leaf.SerialNumber.String(), leaf.NotBefore, leaf.NotAfter); err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, `INSERT INTO node_certificates(fingerprint,node_id,serial,certificate_pem,not_before,not_after,status,issuer_sha256)
 VALUES($1,'node-a',$2,$3,$4,$5,'active',$6)`, fingerprint[:], leaf.SerialNumber.String(), cert, leaf.NotBefore, leaf.NotAfter, issuerHash[:]); err != nil {
		t.Fatal(err)
	}
	tr := client.Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.Certificates = []tls.Certificate{pair}
	node := &http.Client{Transport: tr, Timeout: client.Timeout, CheckRedirect: client.CheckRedirect}
	defer node.CloseIdleConnections()
	store := machines.NewStore(db)
	if err = store.ConfigureCapacity(ctx, actor, "node-a", machines.Capacity{VCPUs: 1, MemoryMiB: 768, DiskMiB: 768}); err != nil {
		t.Fatal(err)
	}
	if err = store.ConfigureQuota(ctx, actor, project, machines.Quota{Pool: "lab", Machines: 4, VCPUs: 10, MemoryMiB: 10000, DiskMiB: 10000}); err != nil {
		t.Fatal(err)
	}
	template, _, err := store.RegisterTemplate(ctx, actor, "fixture", machines.TemplateSpec{Name: "fixture", Pool: "lab", ArtifactPolicyID: policy, VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512})
	if err != nil {
		t.Fatal(err)
	}
	create := func(key string) *http.Request {
		t.Helper()
		payload, _ := json.Marshal(map[string]string{"key": key, "template_id": template.ID})
		req, err := http.NewRequestWithContext(ctx, "POST", cfg.ExternalOrigin+"/v1/projects/"+project+"/machines", strings.NewReader(string(payload)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Origin", cfg.ExternalOrigin)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", auth.CSRF(login.SessionToken))
		req.AddCookie(&http.Cookie{Name: "__Host-shapebox", Value: login.SessionToken})
		return req
	}
	count := func(want int) {
		t.Helper()
		for _, table := range []string{"operations", "machines", "machine_reservations", "machine_incarnations", "outbox_events", "audit_events WHERE action='machine.create'"} {
			var n int
			if err := db.QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&n); err != nil || n != want {
				t.Fatalf("%s count %d want %d: %v", table, n, want, err)
			}
		}
	}
	blocker, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback()
	var pid int
	var before int64
	var prev []byte
	if err = blocker.QueryRowContext(ctx, "SELECT pg_backend_pid(),seq,row_hash FROM audit_chain_head FOR UPDATE").Scan(&pid, &before, &prev); err != nil {
		t.Fatal(err)
	}
	req := create("retry")
	done := make(chan error, 1)
	go func() {
		res, e := client.Do(req)
		if res != nil {
			res.Body.Close()
		}
		done <- e
	}()
	// Prove the blocked transaction belongs to this schema and already
	// holds write locks on every admission table. No backend is terminated.
	var writer int
	deadline := time.Now().Add(4 * time.Second)
	for {
		err = db.QueryRowContext(ctx, `SELECT a.pid FROM pg_stat_activity a
 WHERE a.application_name=current_setting('application_name') AND $1=ANY(pg_blocking_pids(a.pid))
 AND a.query LIKE 'SELECT seq,row_hash,%audit_chain_head%FOR UPDATE%'
 AND (SELECT count(DISTINCT l.relation) FROM pg_locks l
 WHERE l.pid=a.pid AND l.granted AND l.mode='RowExclusiveLock'
 AND l.relation IN ('operations'::regclass,'machines'::regclass,'machine_reservations'::regclass,
 'machine_incarnations'::regclass,'outbox_events'::regclass))=5`, pid).Scan(&writer)
		if err == nil {
			break
		}
		if err != sql.ErrNoRows || time.Now().After(deadline) {
			t.Fatal("create did not reach blocked audit head", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	count(0)
	select {
	case <-done:
		t.Fatal("request ended before the kill")
	default:
	}
	kill(first)
	if err := <-done; !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, syscall.ECONNRESET) {
		t.Fatal("expected interrupted TLS connection", err)
	}
	if err = blocker.Rollback(); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(5 * time.Second)
	for {
		var gone bool
		if err = db.QueryRowContext(ctx, "SELECT NOT EXISTS(SELECT FROM pg_stat_activity WHERE pid=$1)", writer).Scan(&gone); err != nil {
			t.Fatal(err)
		}
		if gone {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("abandoned backend still present")
		}
		time.Sleep(10 * time.Millisecond)
	}
	count(0)
	var unchanged bool
	if err = db.QueryRowContext(ctx, "SELECT seq=$1 AND row_hash=$2 FROM audit_chain_head", before, prev).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("pre-commit crash advanced the audit head", err)
	}
	admit := func(replay bool) machines.Machine {
		t.Helper()
		res, err := client.Do(create("retry"))
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var reply struct {
			Machine  machines.Machine
			Replayed *bool
		}
		if res.StatusCode != 202 || json.NewDecoder(res.Body).Decode(&reply) != nil || reply.Replayed == nil || *reply.Replayed != replay ||
			reply.Machine.ID == "" || reply.Machine.OperationID == "" || reply.Machine.AssignmentID == "" || reply.Machine.ProjectID != project || reply.Machine.NodeID != "node-a" {
			t.Fatal("unexpected creation or replay", res.StatusCode)
		}
		count(1)
		return reply.Machine
	}
	second := start()
	accepted := admit(false)
	var eventID, payload string
	if err = db.QueryRowContext(ctx, "SELECT id,payload::text FROM outbox_events WHERE operation_id=$1", accepted.OperationID).Scan(&eventID, &payload); err != nil {
		t.Fatal(err)
	}
	kill(second) // committed, still awaiting the node's first acknowledgement
	third := start()
	if !reflect.DeepEqual(admit(true), accepted) {
		t.Fatal("replay changed admission")
	}
	res, err := client.Do(create("competing"))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var refusal struct{ Error string }
	if res.StatusCode != 409 || json.NewDecoder(res.Body).Decode(&refusal) != nil || refusal.Error != "no_capacity" {
		t.Fatal("slot was not retained", res.StatusCode)
	}
	count(1)
	var ok bool
	if err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM machines m
 JOIN machine_reservations r ON r.machine_id=m.id AND r.node_id=m.node_id
 JOIN machine_incarnations i ON i.operation_id=m.operation_id AND i.assignment_id=m.assignment_id
 JOIN outbox_events o ON o.operation_id=m.operation_id AND o.event_type='operation.requested' AND o.id=$5 AND o.payload::text=$6
 JOIN node_inventory n ON n.id=m.node_id AND n.state='Ready'
 JOIN audit_events e ON e.operation_id=m.operation_id AND e.target_id=m.id AND e.actor_id=$4 AND e.action='machine.create'
 WHERE m.id=$1 AND m.operation_id=$2 AND m.assignment_id=$3 AND i.admission_result IS NOT NULL AND NOT EXISTS(SELECT FROM machine_command_receipts)
 AND r.released_at IS NULL AND r.compute_released_at IS NULL AND r.vcpus=1 AND r.memory_mib=768 AND r.disk_mib=768)`, accepted.ID, accepted.OperationID, accepted.AssignmentID, actor, eventID, payload).Scan(&ok); err != nil || !ok {
		t.Fatal("admission evidence", err)
	}
	post := func(path string, input any, status int, out any) {
		t.Helper()
		data, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.ExternalOrigin+"/v1/nodes/commands/"+path, bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := node.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != status || json.NewDecoder(resp.Body).Decode(out) != nil {
			t.Fatal(path, resp.StatusCode)
		}
	}
	var next struct{ Command *machines.Command }
	post("next", struct{}{}, 200, &next)
	cmd := next.Command
	if cmd == nil || !cmd.Valid() || cmd.MachineID != accepted.ID || cmd.OperationID != accepted.OperationID || cmd.AssignmentID != accepted.AssignmentID || cmd.NodeID != accepted.NodeID {
		t.Fatal("wrong post-crash command")
	}
	ack := map[string]string{"operation_id": cmd.OperationID, "command_sha256": cmd.SHA256()}
	var receipt machines.CommandReceipt
	post("ack", ack, 200, &receipt)
	if receipt.OperationID != cmd.OperationID || receipt.AssignmentID != cmd.AssignmentID || receipt.NodeID != cmd.NodeID || receipt.CommandSHA256 != cmd.SHA256() || receipt.ReceivedAt.IsZero() || receipt.Scope != "assignment_received" || receipt.Executed {
		t.Fatal("wrong assignment receipt")
	}
	kill(third)
	fourth := start()
	var replay machines.CommandReceipt
	post("ack", ack, 200, &replay)
	if replay != receipt {
		t.Fatal("receipt changed across restart")
	}
	ack["command_sha256"] = strings.Repeat("b", 64)
	var conflict struct{ Error string }
	post("ack", ack, 409, &conflict)
	if conflict.Error != "conflict" {
		t.Fatal("changed acknowledgement did not conflict")
	}
	// Reuse the populated response so a missing command key cannot pass as null.
	post("next", struct{}{}, 200, &next)
	if next.Command != nil || !reflect.DeepEqual(admit(true), accepted) {
		t.Fatal("duplicate delivery or changed admission after acknowledgement")
	}
	if err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM machine_command_receipts c JOIN machine_reservations r USING(machine_id,node_id)
 WHERE c.operation_id=$1 AND c.command_sha256=$2 AND c.received_at=$3
 AND c.machine_id=$4 AND c.assignment_id=$5 AND c.node_id=$6
 AND r.released_at IS NULL AND r.compute_released_at IS NULL AND r.disk_released_at IS NULL
 AND r.vcpus=1 AND r.memory_mib=768 AND r.disk_mib=768)`, cmd.OperationID, cmd.SHA256(), receipt.ReceivedAt, accepted.ID, accepted.AssignmentID, accepted.NodeID).Scan(&ok); err != nil || !ok {
		t.Fatal("missing durable receipt or reservation", err)
	}
	t.Log("mTLS acknowledgement replayed after restart with one held assignment and no redelivery")
	if fourth.Process.Signal(syscall.SIGTERM) != nil || fourth.Wait() != nil {
		t.Fatal("replacement did not stop cleanly")
	}
}
