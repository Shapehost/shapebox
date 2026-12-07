package nodeclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/machines"
	"github.com/ccycv/agents-cloud/internal/nodepki"
)

const commandTestNode = "0123456789abcdef0123456789abcdef"

func testAssignedCommand() machines.Command {
	a, _ := json.Marshal(testQualificationObservation().Generation.Artifacts)
	return machines.Command{Version: 1, Action: "machine.create", MachineID: strings.Repeat("1", 32), OperationID: strings.Repeat("2", 32), AssignmentID: strings.Repeat("3", 32), NodeID: commandTestNode, NodeGeneration: strings.Repeat("4", 64), Epoch: 1, Generation: 1, Template: machines.TemplateSpec{Name: "minimal", Pool: "lab", ArtifactPolicyID: strings.Repeat("5", 32), VCPUs: 1, MemoryMiB: 256, OverheadMiB: 64, DiskMiB: 512, SnapshotMiB: 512}, Artifacts: a, ReservedVCPUs: 1, ReservedMemoryMiB: 320, ReservedDiskMiB: 1024}
}
func commandClientFixture(t *testing.T, h http.Handler) (func() *Client, string) {
	t.Helper()
	ca, key, e := nodepki.GenerateCA()
	if e != nil {
		t.Fatal(e)
	}
	issuer, e := nodepki.LoadIssuer(ca, key)
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca)
	server := httptest.NewUnstartedServer(h)
	server.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	t.Cleanup(server.Close)
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if e := os.WriteFile(p, b, 0600); e != nil {
			t.Fatal(e)
		}
		return p
	}
	cfg := Config{ServerURL: server.URL, ServerCAFile: write("server.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})), NodeCAFile: write("node.pem", ca), TicketFile: write("ticket", []byte("unused")), StateDirectory: filepath.Join(dir, "state")}
	c, e := Open(cfg)
	if e != nil {
		t.Fatal(e)
	}
	csr, e := nodepki.ParseCSR(c.state.CSRPEM)
	if e != nil {
		t.Fatal(e)
	}
	cert, _, e := issuer.Issue(csr, commandTestNode, "lab")
	if e != nil {
		t.Fatal(e)
	}
	c.state.NodeID = commandTestNode
	c.state.CertificatePEM = cert
	if e = c.save(); e != nil {
		t.Fatal(e)
	}
	c.Close()
	open := func() *Client {
		c, e := Open(cfg)
		if e != nil {
			t.Fatal(e)
		}
		c.SetQualificationHelpers(nil, func(context.Context, string, string) (hostruntime.Receipt, error) {
			t.Fatal("receipt launched runtime")
			return hostruntime.Receipt{}, nil
		})
		return c
	}
	return open, cfg.StateDirectory
}
func TestReceiveCommandPersistsBeforeAckAndRetriesAcrossRestart(t *testing.T) {
	command := testAssignedCommand()
	receipt := machines.CommandReceipt{OperationID: command.OperationID, AssignmentID: command.AssignmentID, NodeID: command.NodeID, CommandSHA256: command.SHA256(), ReceivedAt: time.Now().UTC(), Scope: "assignment_received"}
	var mu sync.Mutex
	nextCalls, ackCalls := 0, 0
	var stateDir string
	open, dir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/v1/nodes/commands/next":
			nextCalls++
			var c *machines.Command
			if nextCalls == 1 {
				c = &command
			}
			json.NewEncoder(w).Encode(map[string]any{"command": c})
		case "/v1/nodes/commands/ack":
			ackCalls++
			path := filepath.Join(stateDir, "command-inbox", command.OperationID+".command.json")
			data, e := readCommandFile(path)
			if e != nil {
				t.Error("ack preceded durable command", e)
				http.Error(w, "missing", 500)
				return
			}
			var persisted machines.Command
			if json.Unmarshal(data, &persisted) != nil || persisted.SHA256() != command.SHA256() {
				t.Error("persisted command mismatch")
			}
			var in map[string]string
			json.NewDecoder(r.Body).Decode(&in)
			if in["command_sha256"] != command.SHA256() || in["operation_id"] != command.OperationID {
				t.Error("incorrect ack binding")
			}
			if ackCalls == 1 {
				conn, _, e := w.(http.Hijacker).Hijack()
				if e != nil {
					t.Error(e)
					return
				}
				conn.Close()
				return
			}
			json.NewEncoder(w).Encode(receipt)
		default:
			t.Error("unexpected command endpoint", r.URL.Path)
			http.Error(w, "unexpected", 400)
		}
	}))
	mu.Lock()
	stateDir = dir
	mu.Unlock()
	c := open()
	defer func() { c.Close() }()
	if _, e := c.ReceiveCommand(context.Background()); !Retryable(e) {
		t.Fatal("lost ack was not retained", e)
	}
	c.Close()
	c = open()
	got, e := c.ReceiveCommand(context.Background())
	if e != nil || got == nil || got.CommandSHA256 != receipt.CommandSHA256 || !got.ReceivedAt.Equal(receipt.ReceivedAt) || got.Executed {
		t.Fatal(got, e)
	}
	mu.Lock()
	n, a := nextCalls, ackCalls
	mu.Unlock()
	if n != 1 || a != 2 {
		t.Fatal("pending command not retried before next", n, a)
	}
	c.Close()
	c = open()
	got, e = c.ReceiveCommand(context.Background())
	if e != nil || got != nil {
		t.Fatal("empty poll", got, e)
	}
	commands, receipts, e := c.readCommandInbox(filepath.Join(dir, "command-inbox"))
	if e != nil || len(commands) != 1 || len(receipts) != 1 {
		t.Fatal("inbox history lost", e)
	}
}
func TestReceiveCommandRejectsWrongNodeWithoutAcknowledgement(t *testing.T) {
	command := testAssignedCommand()
	command.NodeID = "other"
	acks := 0
	var mu sync.Mutex
	open, dir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path == "/v1/nodes/commands/ack" {
			acks++
		}
		json.NewEncoder(w).Encode(map[string]any{"command": command})
	}))
	c := open()
	defer c.Close()
	if _, e := c.ReceiveCommand(context.Background()); e == nil {
		t.Fatal("foreign-node command accepted")
	}
	mu.Lock()
	a := acks
	mu.Unlock()
	if a != 0 {
		t.Fatal("invalid command acknowledged")
	}
	if _, e := os.Stat(filepath.Join(dir, "command-inbox")); !os.IsNotExist(e) {
		t.Fatal("invalid command allocated inbox", e)
	}
}
func TestCommandInboxRejectsCorruptionAndOrphanReceipt(t *testing.T) {
	for _, kind := range []string{"partial", "unknown", "symlink", "orphan", "wrong-hash", "executed"} {
		t.Run(kind, func(t *testing.T) {
			c := Client{cfg: Config{StateDirectory: t.TempDir()}, state: state{NodeID: commandTestNode}}
			dir := filepath.Join(c.cfg.StateDirectory, "command-inbox")
			if e := c.ensureCommandInbox(dir); e != nil {
				t.Fatal(e)
			}
			command := testAssignedCommand()
			raw, e := canonicalCommand(command)
			if e != nil {
				t.Fatal(e)
			}
			path := filepath.Join(dir, command.OperationID+".command.json")
			if kind != "orphan" {
				if e = os.WriteFile(path, raw, 0600); e != nil {
					t.Fatal(e)
				}
			}
			switch kind {
			case "partial":
				e = os.WriteFile(path, []byte("{"), 0600)
			case "unknown":
				e = os.WriteFile(filepath.Join(dir, "unknown"), []byte("x"), 0600)
			case "symlink":
				if e = os.Remove(path); e == nil {
					e = os.Symlink("/nonexistent", path)
				}
			default:
				r := machines.CommandReceipt{OperationID: command.OperationID, AssignmentID: command.AssignmentID, NodeID: command.NodeID, CommandSHA256: command.SHA256(), ReceivedAt: time.Now().UTC(), Scope: "assignment_received"}
				if kind == "wrong-hash" {
					r.CommandSHA256 = strings.Repeat("f", 64)
				}
				if kind == "executed" {
					r.Executed = true
				}
				data, _ := json.Marshal(r)
				e = os.WriteFile(filepath.Join(dir, command.OperationID+".receipt.json"), data, 0600)
			}
			if e != nil {
				t.Fatal(e)
			}
			if _, _, e = c.readCommandInbox(dir); e == nil {
				t.Fatal("unsafe inbox accepted", kind)
			}
		})
	}
}
func TestCommandImmutableReplayAndCollision(t *testing.T) {
	// The inbox is a private journal directory (0700) below its state
	// directory; the writer checks it on its descriptor (SEC-90).
	dir := filepath.Join(t.TempDir(), "command-inbox")
	if e := os.Mkdir(dir, 0o700); e != nil {
		t.Fatal(e)
	}
	command := testAssignedCommand()
	raw, e := canonicalCommand(command)
	if e != nil {
		t.Fatal(e)
	}
	name := command.OperationID + ".command.json"
	if e = writeCommandImmutable(dir, name, raw); e != nil {
		t.Fatal(e)
	}
	if e = writeCommandImmutable(dir, name, raw); e != nil {
		t.Fatal(e)
	}
	command.Template.Name = "changed"
	changed, e := canonicalCommand(command)
	if e != nil {
		t.Fatal(e)
	}
	if e = writeCommandImmutable(dir, name, changed); e == nil {
		t.Fatal("changed command overwritten")
	}
}

func TestCommandInboxSaturationRefusesNewCommandWithoutAck(t *testing.T) {
	command := testAssignedCommand()
	var mu sync.Mutex
	acks := 0
	open, dir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path == "/v1/nodes/commands/ack" {
			acks++
			http.Error(w, "unexpected ACK", 500)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"command": command})
	}))
	c := open()
	defer c.Close()
	inbox := filepath.Join(dir, "command-inbox")
	if e := c.ensureCommandInbox(inbox); e != nil {
		t.Fatal(e)
	}
	for i := 1; i <= 1024; i++ {
		stored := command
		stored.OperationID = fmt.Sprintf("%032x", i)
		stored.MachineID = fmt.Sprintf("%032x", i+1024)
		stored.AssignmentID = fmt.Sprintf("%032x", i+2048)
		raw, e := canonicalCommand(stored)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(inbox, stored.OperationID+".command.json"), raw, 0600); e != nil {
			t.Fatal(e)
		}
		receipt := machines.CommandReceipt{OperationID: stored.OperationID, AssignmentID: stored.AssignmentID, NodeID: stored.NodeID, CommandSHA256: stored.SHA256(), ReceivedAt: time.Now().UTC(), Scope: "assignment_received"}
		raw, e = json.Marshal(receipt)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(inbox, stored.OperationID+".receipt.json"), raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := c.ReceiveCommand(context.Background()); e == nil || !strings.Contains(e.Error(), "retention required") {
		t.Fatal("full inbox admitted new command", e)
	}
	mu.Lock()
	count := acks
	mu.Unlock()
	if count != 0 {
		t.Fatal("full inbox acknowledged new command")
	}
	entries, e := os.ReadDir(inbox)
	if e != nil || len(entries) != 2048 {
		t.Fatal("full inbox changed", len(entries), e)
	}
}
func TestCommandPersistenceFailurePreventsAcknowledgement(t *testing.T) {
	command := testAssignedCommand()
	var mu sync.Mutex
	acks := 0
	var stateDir string
	open, dir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path == "/v1/nodes/commands/ack" {
			acks++
			http.Error(w, "unexpected ACK", 500)
			return
		}
		// Introduce an unsafe destination after the initial inbox scan, before the
		// command write. Exclusive persistence must fail before a network ACK.
		inbox := filepath.Join(stateDir, "command-inbox")
		if e := os.Mkdir(inbox, 0700); e != nil {
			t.Error(e)
		}
		if e := os.Mkdir(filepath.Join(inbox, command.OperationID+".command.json"), 0700); e != nil {
			t.Error(e)
		}
		json.NewEncoder(w).Encode(map[string]any{"command": command})
	}))
	mu.Lock()
	stateDir = dir
	mu.Unlock()
	c := open()
	defer c.Close()
	if _, e := c.ReceiveCommand(context.Background()); e == nil {
		t.Fatal("persistence failure ignored")
	}
	mu.Lock()
	count := acks
	mu.Unlock()
	if count != 0 {
		t.Fatal("command acknowledged before durable persistence")
	}
	if _, e := os.Stat(filepath.Join(dir, "command-inbox", command.OperationID+".receipt.json")); !os.IsNotExist(e) {
		t.Fatal("receipt recorded despite persistence failure", e)
	}
}
func TestExistingCommandInboxStillRequiresDurableParent(t *testing.T) {
	// An existing inbox may be left by a creation interrupted before parent sync.
	// A missing configured parent must therefore fail even when inbox validation
	// succeeds; validating only the child would silently skip publication.
	root := t.TempDir()
	inbox := filepath.Join(root, "command-inbox")
	if e := os.Mkdir(inbox, 0700); e != nil {
		t.Fatal(e)
	}
	c := Client{cfg: Config{StateDirectory: filepath.Join(root, "missing-parent")}}
	if e := c.ensureCommandInbox(inbox); e == nil {
		t.Fatal("existing inbox skipped parent durability check")
	}
	c.cfg.StateDirectory = root
	if e := c.ensureCommandInbox(inbox); e != nil {
		t.Fatal("valid existing inbox failed", e)
	}
}
