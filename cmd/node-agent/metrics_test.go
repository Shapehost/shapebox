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
	if !strings.Contains(out, "agents_cloud_node_certificate_expiry_seconds NaN") || !strings.Contains(out, `agents_cloud_node_heartbeats_total{result="failure"} 0`) || !strings.Contains(out, `agents_cloud_build_info{component="node-agent",`) {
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
	if out := nodeScrape(t, m); strings.Contains(out, "agents_cloud_node_publication_journal_records{") {
		t.Fatalf("journal records exported before the first publication poll:\n%s", out)
	}
	m.observe(fakeNodeSource{notAfter: now.Add(90 * time.Minute), commands: 3, receipt: 2, journal: 520, refused: 8, journalKnown: true})
	m.observe(fakeNodeSource{err: errors.New("state unreadable")})
	out = nodeScrape(t, m)
	for _, want := range []string{
		`agents_cloud_node_heartbeats_total{result="success"} 1`,
		`agents_cloud_node_heartbeats_total{result="failure"} 1`,
		`agents_cloud_node_heartbeats_total{result="degraded"} 1`,
		`agents_cloud_node_heartbeat_duration_seconds_count 3`,
		`agents_cloud_node_worker_errors_total{worker="exec"} 1`,
		`agents_cloud_node_worker_errors_total{worker="lifecycle_reconcile"} 1`,
		`agents_cloud_node_worker_errors_total{worker="terminal_relay"} 0`,
		`agents_cloud_node_command_inbox_records{record="command"} 3`,
		`agents_cloud_node_command_inbox_records{record="receipt"} 2`,
		`agents_cloud_node_publication_journal_records{record="journal"} 520`,
		`agents_cloud_node_publication_journal_records{record="retire_refused"} 8`,
		`agents_cloud_node_certificate_expiry_seconds 5400`,
		`agents_cloud_node_certificate_not_after_timestamp_seconds 1.8000054e+09`,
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
	if resp.StatusCode != 200 || !strings.Contains(string(body), `agents_cloud_node_heartbeats_total{result="success"} 1`) || !strings.Contains(string(body), `agents_cloud_node_filesystem_free_bytes{volume="state"} `) {
		t.Fatal(resp.StatusCode, string(body))
	}
	stop()
	if _, err = http.Get("http://" + addr + "/metrics"); err == nil {
		t.Fatal("listener survived shutdown")
	}
}
