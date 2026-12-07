package nodeclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/machines"
	"github.com/ccycv/agents-cloud/internal/nodepki"
)

// SNP-33 crash matrices for node publication journal retention, following
// the hostruntime M5-05 matrices. Every durable boundary of one retirement:
//
//	retire-request   before the control-plane request
//	retire-confirmed after a valid confirmation, before the unlink
//	unlink           immediately before the unlink
//	unlinked         after the unlink, before the directory sync
//	synced           after the directory sync
//
// is hit by (a) an abrupt stop of the node process (in-process, all later
// node and control-plane activity refused), (b) a power loss, which also
// loses an unlink that was not followed by a directory sync, and (c) an I/O
// error, reported before the step or after it took effect. A reply lost after
// the control-plane commit is a separate case.
//
// Invariants, at the crash state and after a fault-free replay by a fresh
// client: the journal always reads back valid; a record is absent only if
// the control plane holds its retirement; the replay converges on exactly
// the keep window, with every retired record absent and only the oldest
// terminal records retired. TestPublicationJournalRetirementProcessDeath
// repeats the process-death case with a real SIGKILL of a child process.

const retentionCrashRecords = publicationJournalKeep + 8

var retentionPoints = []string{"retire-request", "retire-confirmed", "unlink", "unlinked", "synced"}

var errInjectedDeath = errors.New("injected process death")

type retentionFault struct {
	point string
	nth   int // 1-based occurrence of the point
	mode  string
}

// retentionCheck verifies the crash-state and replay invariants.
func retentionCheck(t *testing.T, name string, c *Client, cp *retentionCP, records []publicationState, converged bool) {
	t.Helper()
	ids := journalIDs(t, c)
	cp.mu.Lock()
	retired := map[string]bool{}
	for id := range cp.retired {
		retired[id] = true
	}
	cp.mu.Unlock()
	for _, s := range records {
		id := s.Command.PublicationID
		if !ids[id] && !retired[id] {
			t.Fatalf("%s: record %s freed without a control-plane retirement", name, id)
		}
	}
	if !converged {
		return
	}
	order := oldestFirst(records)
	if len(ids) != publicationJournalKeep {
		t.Fatalf("%s: replay kept %d records, want %d", name, len(ids), publicationJournalKeep)
	}
	for i, id := range order {
		if old := i < len(records)-publicationJournalKeep; ids[id] == old || retired[id] != old {
			t.Fatalf("%s: record %s (age rank %d) present=%v retired=%v", name, id, i, ids[id], retired[id])
		}
	}
}

func runRetentionFault(t *testing.T, f retentionFault, dropReply bool) {
	t.Parallel()
	name := fmt.Sprintf("%s#%d/%s/drop=%v", f.point, f.nth, f.mode, dropReply)
	records := retentionRecords(retentionCrashRecords)
	cp := newRetentionCP(t, records)
	cp.dropReply = dropReply
	var dead atomic.Bool
	idle := idleRetentionCP(t, cp)
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if dead.Load() {
			http.Error(w, "node is dead", 503)
			return
		}
		idle.ServeHTTP(w, r)
	}))
	c := reconcilingClient(t, open)
	writeRetentionJournal(t, c, records)
	dir := filepath.Join(c.cfg.StateDirectory, "publications")
	seen := map[string]int{}
	hit := false
	c.publicationJournalFault = func(point, id string) error {
		if dead.Load() {
			return errInjectedDeath
		}
		seen[point]++
		if point != f.point || seen[point] != f.nth {
			return nil
		}
		hit = true
		switch f.mode {
		case "eio":
			return syscall.EIO
		case "power-loss":
			// Lose every namespace change since the last directory sync: only
			// this record's unlink can be unsynced here.
			if point == "unlinked" {
				s := records[indexOfRecord(records, id)]
				raw, _ := json.Marshal(s)
				if e := os.WriteFile(filepath.Join(dir, id+".json"), raw, 0600); e != nil {
					t.Fatal(e)
				}
			}
		}
		if f.mode != "eio" {
			dead.Store(true)
		}
		return errInjectedDeath
	}
	if e := c.ReconcilePublications(context.Background()); e == nil && !dropReply {
		t.Fatalf("%s: injected fault not reported", name)
	}
	if !hit && !dropReply {
		t.Fatalf("%s: fault point never reached", name)
	}
	c.publicationJournalFault = nil
	c.Close()
	dead.Store(false)
	cp.mu.Lock()
	cp.dropReply = false
	cp.mu.Unlock()
	restarted := reconcilingClient(t, open)
	defer restarted.Close()
	retentionCheck(t, name+"/crash", restarted, cp, records, false)
	for poll := 0; poll < 4; poll++ {
		if e := restarted.ReconcilePublications(context.Background()); e != nil {
			t.Fatalf("%s: replay poll %d: %v", name, poll, e)
		}
	}
	retentionCheck(t, name+"/replay", restarted, cp, records, true)
	if entries, _ := os.ReadDir(dir); len(entries) != publicationJournalKeep {
		t.Fatalf("%s: stray journal entries: %d", name, len(entries))
	}
}

func indexOfRecord(records []publicationState, id string) int {
	for i, s := range records {
		if s.Command.PublicationID == id {
			return i
		}
	}
	panic("unknown record " + id)
}

func TestPublicationJournalRetirementFaultAtEveryDurableBoundary(t *testing.T) {
	for _, point := range retentionPoints {
		for _, nth := range []int{1, 3} {
			for _, mode := range []string{"process-death", "power-loss", "eio"} {
				f := retentionFault{point, nth, mode}
				t.Run(fmt.Sprintf("%s-%d-%s", point, nth, mode), func(t *testing.T) { runRetentionFault(t, f, false) })
			}
		}
	}
	// The control plane commits and the reply is lost: nothing is freed and
	// the batch stops; the next poll's request is an exact replay.
	t.Run("lost-reply", func(t *testing.T) { runRetentionFault(t, retentionFault{"none", 1, "process-death"}, true) })
}

// Real process death: a child test process runs one poll against a control
// plane whose retirements are durable in a file, and SIGKILLs itself at the
// boundary (no deferred cleanup runs). The parent reopens the same state.
const retentionChildEnv = "NODECLIENT_RETENTION_CHILD"

type retentionChildSpec struct {
	Dir   string `json:"dir"`
	Point string `json:"point"`
	Nth   int    `json:"nth"`
}

// persistentRetentionClient opens a client whose CA, node identity and state
// live in dir, so a child process and its parent share them.
func persistentRetentionClient(t *testing.T, dir string, h http.Handler) (_ *Client, stop func()) {
	t.Helper()
	caPath, keyPath := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca.key")
	if _, e := os.Stat(caPath); os.IsNotExist(e) {
		ca, key, e := nodepki.GenerateCA()
		if e != nil {
			t.Fatal(e)
		}
		if os.WriteFile(caPath, ca, 0600) != nil || os.WriteFile(keyPath, key, 0600) != nil {
			t.Fatal("write CA")
		}
	}
	ca, _ := os.ReadFile(caPath)
	key, _ := os.ReadFile(keyPath)
	issuer, e := nodepki.LoadIssuer(ca, key)
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca)
	// Node state binds the server URL, so every process serves on the port
	// the first one chose.
	addr := "127.0.0.1:0"
	if raw, e := os.ReadFile(filepath.Join(dir, "addr")); e == nil {
		addr = string(raw)
	}
	listener, e := net.Listen("tcp", addr)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(dir, "addr"), []byte(listener.Addr().String()), 0600); e != nil {
		t.Fatal(e)
	}
	server := httptest.NewUnstartedServer(h)
	server.Listener.Close()
	server.Listener = listener
	server.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	t.Cleanup(server.Close)
	stop = server.Close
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
	if c.state.NodeID == "" {
		csr, e := nodepki.ParseCSR(c.state.CSRPEM)
		if e != nil {
			t.Fatal(e)
		}
		cert, _, e := issuer.Issue(csr, commandTestNode, "lab")
		if e != nil {
			t.Fatal(e)
		}
		c.state.NodeID, c.state.CertificatePEM = commandTestNode, cert
		if e = c.save(); e != nil {
			t.Fatal(e)
		}
		c.Close()
		if c, e = Open(cfg); e != nil {
			t.Fatal(e)
		}
	}
	c.SetQualificationHelpers(nil, func(context.Context, string, string) (hostruntime.Receipt, error) {
		t.Fatal("receipt launched runtime")
		return hostruntime.Receipt{}, nil
	})
	c.mu.Lock()
	c.cfg.PublicationReconciliation = true
	c.mu.Unlock()
	return c, stop
}

func loadRetentionCP(t *testing.T, dir string, records []publicationState) *retentionCP {
	cp := newRetentionCP(t, records)
	cp.persist = filepath.Join(dir, "cp.json")
	if raw, e := os.ReadFile(cp.persist); e == nil {
		if e = json.Unmarshal(raw, &cp.retired); e != nil {
			t.Fatal(e)
		}
	} else if !os.IsNotExist(e) {
		t.Fatal(e)
	}
	return cp
}

func TestPublicationJournalRetentionChild(t *testing.T) {
	raw := os.Getenv(retentionChildEnv)
	if raw == "" {
		t.Skip("child process only")
	}
	var spec retentionChildSpec
	if e := json.Unmarshal([]byte(raw), &spec); e != nil {
		t.Fatal(e)
	}
	records := retentionRecords(retentionCrashRecords)
	cp := loadRetentionCP(t, spec.Dir, records)
	c, _ := persistentRetentionClient(t, spec.Dir, idleRetentionCP(t, cp))
	seen := 0
	c.publicationJournalFault = func(point, _ string) error {
		if point == spec.Point {
			if seen++; seen == spec.Nth {
				syscall.Kill(os.Getpid(), syscall.SIGKILL)
				select {}
			}
		}
		return nil
	}
	c.ReconcilePublications(context.Background())
	t.Fatal("child was not killed at", spec.Point)
}

func TestPublicationJournalRetirementProcessDeath(t *testing.T) {
	if os.Getenv(retentionChildEnv) != "" {
		t.Skip("parent only")
	}
	for _, point := range retentionPoints {
		for _, nth := range []int{1, 4} {
			t.Run(fmt.Sprintf("%s-%d", point, nth), func(t *testing.T) {
				dir := t.TempDir()
				records := retentionRecords(retentionCrashRecords)
				cp := loadRetentionCP(t, dir, records)
				c, stop := persistentRetentionClient(t, dir, idleRetentionCP(t, cp))
				writeRetentionJournal(t, c, records)
				c.Close()
				stop()
				spec, _ := json.Marshal(retentionChildSpec{dir, point, nth})
				cmd := exec.Command(os.Args[0], "-test.run=^TestPublicationJournalRetentionChild$", "-test.count=1")
				cmd.Env = append(os.Environ(), retentionChildEnv+"="+string(spec))
				out, e := cmd.CombinedOutput()
				var exit *exec.ExitError
				if !errors.As(e, &exit) || !exit.Sys().(syscall.WaitStatus).Signaled() || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
					t.Fatalf("child not killed at %s: %v\n%s", point, e, out)
				}
				cp = loadRetentionCP(t, dir, records)
				restarted, _ := persistentRetentionClient(t, dir, idleRetentionCP(t, cp))
				defer restarted.Close()
				retentionCheck(t, point+"/crash", restarted, cp, records, false)
				for poll := 0; poll < 3; poll++ {
					if e := restarted.ReconcilePublications(context.Background()); e != nil {
						t.Fatal("replay", e)
					}
				}
				retentionCheck(t, point+"/replay", restarted, cp, records, true)
			})
		}
	}
}

// The candidate set holds only records with no node work left.
func TestPublicationRetirementCandidatesAreTerminalOnly(t *testing.T) {
	records := map[string]publicationState{}
	terminal := retentionRecords(4)
	for _, s := range terminal {
		records[s.Command.PublicationID] = s
	}
	unfinished := []publicationState{}
	for i, s := range retentionRecords(6)[4:] {
		if i == 0 {
			s.Released = nil // verified upload, CP release acknowledgement pending
		} else {
			s.CancelReleased = nil // drained cancellation, release acknowledgement pending
		}
		unfinished = append(unfinished, s)
		records[s.Command.PublicationID] = s
	}
	got := publicationRetirementCandidates(records)
	if len(got) != len(terminal) {
		t.Fatal("unfinished record offered for retirement", len(got))
	}
	for i, c := range got {
		if want := oldestFirst(terminal)[i]; c.request.PublicationID != want {
			t.Fatal("candidate order", i, c.request.PublicationID, want)
		}
		in, ok := retirementRequest(records[c.request.PublicationID])
		if !ok || machines.PublicationReceiptSHA256(in.Receipt) != machines.PublicationReceiptSHA256(c.request.Receipt) || in.Outcome != c.request.Outcome {
			t.Fatal("candidate request does not bind the held receipt")
		}
	}
}

// A freed slot may be reused in the same poll. Power loss right after the
// poll loses every unlink that no directory sync followed; the journal must
// still read back within publicationInboxLimit.
func TestPublicationJournalPowerLossAfterSlotReuseNeverOverfills(t *testing.T) {
	records := retentionRecords(publicationInboxLimit)
	cp := newRetentionCP(t, records)
	unjournaled := nodePublicationCommand()
	unjournaled.PublicationID, unjournaled.OperationID = strings.Repeat("9", 32), strings.Repeat("8", 32)
	cancellation := machines.PublicationCancellation{Command: unjournaled, CancelOperationID: strings.Repeat("7", 32), RequestedAt: time.Now().UTC()}
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cp.serve(w, r) {
			return
		}
		switch r.URL.Path {
		case "/v1/nodes/publications/cancellation-next":
			json.NewEncoder(w).Encode(map[string]any{"cancellation": cancellation})
		case "/v1/nodes/publications/drained":
			http.Error(w, "later", 503)
		default:
			t.Error("unexpected path", r.URL.Path)
			http.Error(w, "missing", 404)
		}
	}))
	c := reconcilingClient(t, open)
	defer c.Close()
	writeRetentionJournal(t, c, records)
	dir := filepath.Join(c.cfg.StateDirectory, "publications")
	unsynced := map[string]bool{}
	c.publicationJournalFault = func(point, id string) error {
		if point == "unlinked" {
			unsynced[id] = true
		}
		return nil
	}
	real := publicationJournalSync
	publicationJournalSync = func(d *os.File) error {
		e := real(d)
		if e == nil && d.Name() == dir {
			unsynced = map[string]bool{}
		}
		return e
	}
	t.Cleanup(func() { publicationJournalSync = real })
	c.ReconcilePublications(context.Background())
	if _, e := os.Stat(filepath.Join(dir, unjournaled.PublicationID+".json")); e != nil {
		t.Fatal("freed slot not reused", e)
	}
	for id := range unsynced {
		raw, _ := json.Marshal(records[indexOfRecord(records, id)])
		if e := os.WriteFile(filepath.Join(dir, id+".json"), raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	got, e := c.readPublications(context.Background())
	if e != nil || len(got) > publicationInboxLimit {
		t.Fatal("power loss overfilled the journal", len(got), e)
	}
}

// A failed directory sync after an unlink does not free the slot: the batch
// stops, and a full journal still refuses the cancellation it cannot record,
// because the unlink may come back after a power loss.
func TestPublicationJournalSyncFailureKeepsSlotUsed(t *testing.T) {
	records := retentionRecords(publicationInboxLimit)
	cp := newRetentionCP(t, records)
	unjournaled := nodePublicationCommand()
	unjournaled.PublicationID, unjournaled.OperationID = strings.Repeat("9", 32), strings.Repeat("8", 32)
	cancellation := machines.PublicationCancellation{Command: unjournaled, CancelOperationID: strings.Repeat("7", 32), RequestedAt: time.Now().UTC()}
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cp.serve(w, r) {
			return
		}
		switch r.URL.Path {
		case "/v1/nodes/publications/cancellation-next":
			json.NewEncoder(w).Encode(map[string]any{"cancellation": cancellation})
		case "/v1/nodes/publications/collection-next":
			json.NewEncoder(w).Encode(map[string]any{"collection_page": nil})
		default:
			t.Error("unexpected path", r.URL.Path)
			http.Error(w, "missing", 404)
		}
	}))
	c := reconcilingClient(t, open)
	defer c.Close()
	writeRetentionJournal(t, c, records)
	dir := filepath.Join(c.cfg.StateDirectory, "publications")
	real := publicationJournalSync
	publicationJournalSync = func(d *os.File) error {
		if d.Name() == dir {
			return syscall.EIO
		}
		return real(d)
	}
	t.Cleanup(func() { publicationJournalSync = real })
	e := c.ReconcilePublications(context.Background())
	if !errors.Is(e, syscall.EIO) || !errors.Is(e, errPublicationInboxFull) {
		t.Fatal("sync failure or full journal not reported", e)
	}
	if calls := cp.retireCalls(); len(calls) != 1 {
		t.Fatal("retirement continued after a failed directory sync", len(calls))
	}
	if _, e := os.Stat(filepath.Join(dir, unjournaled.PublicationID+".json")); !os.IsNotExist(e) {
		t.Fatal("cancellation journaled into a slot that is not durably free", e)
	}
}
