package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/nodeclient"
)

type fakeNodeSource struct {
	notAfter          time.Time
	commands, receipt int
	journal, refused  int
	journalKnown      bool
	err               error
}

func (f fakeNodeSource) CertificateNotAfter() (time.Time, error) { return f.notAfter, f.err }
func (f fakeNodeSource) CommandInboxRecords() (int, int, error) {
	return f.commands, f.receipt, f.err
}
func (f fakeNodeSource) PublicationJournalRecords() (int, int, bool) {
	return f.journal, f.refused, f.journalKnown
}

func nodeScrape(t *testing.T, m *nodeMetrics) string {
	t.Helper()
	var b bytes.Buffer
	if _, err := m.registry.WriteTo(&b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestNodeMetricsHeartbeatWorkersInboxAndCertificate(t *testing.T) {
	m, err := newNodeMetrics()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	m.now = func() time.Time { return now }
	out := nodeScrape(t, m)
	if !strings.Contains(out, "shapebox_node_certificate_expiry_seconds NaN") || !strings.Contains(out, `shapebox_node_heartbeats_total{result="failure"} 0`) || !strings.Contains(out, `shapebox_build_info{component="node-agent",`) {
		t.Fatalf("initial exposition:\n%s", out)
	}
	ctx := context.Background()
	m.heartbeat(ctx, time.Now(), nil)
	m.heartbeat(ctx, time.Now(), errors.New("control plane unavailable"))
	m.heartbeat(ctx, time.Now(), &nodeclient.QualificationDeferred{})
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	m.heartbeat(canceled, time.Now(), context.Canceled)
	report := 0
	m.onWorkerError("exec", func() { report++ })()
	m.workerError("lifecycle_reconcile")
	if out := nodeScrape(t, m); strings.Contains(out, "shapebox_node_publication_journal_records{") {
		t.Fatalf("journal records exported before the first publication poll:\n%s", out)
	}
	m.observe(fakeNodeSource{notAfter: now.Add(90 * time.Minute), commands: 3, receipt: 2, journal: 520, refused: 8, journalKnown: true})
	m.observe(fakeNodeSource{err: errors.New("state unreadable")})
	out = nodeScrape(t, m)
	for _, want := range []string{
		`shapebox_node_heartbeats_total{result="success"} 1`,
		`shapebox_node_heartbeats_total{result="failure"} 1`,
		`shapebox_node_heartbeats_total{result="degraded"} 1`,
		`shapebox_node_heartbeat_duration_seconds_count 3`,
		`shapebox_node_worker_errors_total{worker="exec"} 1`,
		`shapebox_node_worker_errors_total{worker="lifecycle_reconcile"} 1`,
		`shapebox_node_worker_errors_total{worker="terminal_relay"} 0`,
		`shapebox_node_command_inbox_records{record="command"} 3`,
		`shapebox_node_command_inbox_records{record="receipt"} 2`,
		`shapebox_node_publication_journal_records{record="journal"} 520`,
		`shapebox_node_publication_journal_records{record="retire_refused"} 8`,
		`shapebox_node_certificate_expiry_seconds 5400`,
		`shapebox_node_certificate_not_after_timestamp_seconds 1.8000054e+09`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
	if report != 1 {
		t.Fatal("original worker report not preserved")
	}
	var disabled *nodeMetrics
	disabled.heartbeat(ctx, time.Now(), nil)
	disabled.workerError("exec")
	disabled.observe(fakeNodeSource{})
	called := false
	disabled.onWorkerError("exec", func() { called = true })()
	if !called {
		t.Fatal("disabled metrics must keep the original callback")
	}
	if m.registry.Refused() != 0 {
		t.Fatal("refused series", m.registry.Refused())
	}
}

func TestNodeMetricsListenerServesLoopback(t *testing.T) {
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.Addr().String()
	probe.Close()
	m, stop, err := startNodeMetrics(addr, map[string]string{"state": t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	m.heartbeat(context.Background(), time.Now(), nil)
	resp, err := http.Get("http://" + addr + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), `shapebox_node_heartbeats_total{result="success"} 1`) || !strings.Contains(string(body), `shapebox_node_filesystem_free_bytes{volume="state"} `) {
		t.Fatal(resp.StatusCode, string(body))
	}
	stop()
	if _, err = http.Get("http://" + addr + "/metrics"); err == nil {
		t.Fatal("listener survived shutdown")
	}
}

func TestPublicationFailureReportsCapacityWithoutChangingWorkerCount(t *testing.T) {
	m, err := newNodeMetrics()
	if err != nil {
		t.Fatal(err)
	}
	const capacity = "shapebox_node_publication_storage_full_total "
	if !strings.Contains(nodeScrape(t, m), "\n"+capacity+"0\n") {
		t.Fatal("missing initial zero for publication capacity refusals")
	}
	for _, metrics := range []*nodeMetrics{nil, m} {
		var out bytes.Buffer
		metrics.reportPublicationFailure(&out, true)
		if metrics != nil && !strings.Contains(nodeScrape(t, m), "\n"+capacity+"1\n") {
			t.Fatal("storage refusal did not increment capacity counter")
		}
		metrics.reportPublicationFailure(&out, false)
		want := "Publication storage full; retaining identity and reservations for retry\n" +
			"Publication incomplete; retaining identity and reservations for retry\n"
		if out.String() != want {
			t.Fatalf("publication log = %q, want %q", out.String(), want)
		}
	}
	scrape := nodeScrape(t, m)
	if !strings.Contains(scrape, "\n"+capacity+"1\n") || m.registry.Refused() != 0 {
		t.Fatal("expected exactly one unlabeled capacity refusal")
	}
	if !strings.Contains(scrape, `shapebox_node_worker_errors_total{worker="publication"} 2`+"\n") {
		t.Fatal("expected one publication worker error per failed pass")
	}
}
