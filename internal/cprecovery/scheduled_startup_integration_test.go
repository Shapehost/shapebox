package cprecovery

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/securityepoch"
	"github.com/shapehost/shapebox/migrations"
)

const keyRefusal = "control plane failed: restored installation keys are missing, do not match the restored metadata, or are the source installation's keys\n"
const scheduledReceiptRefusal = "control plane failed: restored installation receipt is missing, incomplete or does not match configuration\n"
const scheduledDatabaseRefusal = "control plane failed: restored installation database does not match its receipt\n"

// Require the exact startup stage. A timeout or unrelated failure cannot
// prove refusal. Run waits for the child even if the deadline kills it.
func refuseScheduledStartup(t *testing.T, binary string, cfg config.Config, refusal string) {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(privateDir(t), "server.json")
	writeSecret(t, path, raw)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "--config", path)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	exit, ok := err.(*exec.ExitError)
	log := stderr.String()
	if refusal != scheduledReceiptRefusal && refusal != scheduledDatabaseRefusal {
		// Receipt failures precede database preparation. A key mismatch
		// is checked after this fixture's owner-role startup warning.
		line, rest, found := strings.Cut(log, "\n")
		if !found || cfg.RoleSplit() || !strings.HasPrefix(line, "audit_role_split: off: ") {
			t.Fatal("missing database preparation warning before authority check")
		}
		log = rest
	}
	if ctx.Err() != nil || !ok || exit.ExitCode() != 1 || stdout.Len() != 0 || log != refusal {
		t.Fatal("unexpected restored control plane refusal stage or exit status")
	}
}

// Start the actual restored control plane. Keep the receipt-bound origin,
// but route the probe only to this fixture's loopback listener. A fresh
// certificate per launch prevents a different listener from proving readiness.
func prepareScheduledStartup(t *testing.T, fresh restoreTarget) (config.Config, *x509.CertPool, time.Time) {
	t.Helper()
	cfg := fresh.cfg
	origin, err := url.Parse(cfg.ExternalOrigin)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || cfg.RecoveryReceiptSHA256 == "" {
		t.Fatal("expected pinned HTTPS restore configuration")
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{origin.Hostname()},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(5 * time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, public, private)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	leaf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(leaf) {
		t.Fatal("invalid fixture certificate")
	}
	writeSecret(t, cfg.TLSCertFile, leaf)
	writeSecret(t, cfg.TLSKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Listen = listener.Addr().String()
	metrics, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		listener.Close()
		t.Fatal(err)
	}
	cfg.Metrics = &config.MetricsConfig{Listen: metrics.Addr().String()}
	if err = metrics.Close(); err != nil {
		listener.Close()
		t.Fatal(err)
	}
	if err = listener.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	writeSecret(t, fresh.configPath, raw)

	return cfg, roots, now
}

type startupTiming struct {
	started, ready, enrollmentStart, enrolled, checked time.Time
	refusalChecks                                      time.Duration
}

func scheduledStartup(t *testing.T, binary, recovery string, fresh restoreTarget, db *sql.DB, prior scheduledSourceNode, floor, attempt int, priorReceipt config.Config, disposition string) startupTiming {
	t.Helper()
	cfg, roots, now := prepareScheduledStartup(t, fresh)
	refusalStart := time.Now()
	// Each point has a positive startup below. A previous receipt is valid
	// for this origin and schema but belongs to a different restore attempt.
	t.Run("missing_receipt_"+strconv.Itoa(attempt), func(t *testing.T) {
		missing := cfg
		missing.RecoveryReceiptFile = filepath.Join(privateDir(t), "absent.json")
		refuseScheduledStartup(t, binary, missing, scheduledReceiptRefusal)
	})
	t.Run("wrong_plan_"+strconv.Itoa(attempt), func(t *testing.T) {
		r, err := LoadConfiguredReceipt(cfg)
		if err != nil || r.CheckDatabase(t.Context(), db) != nil {
			t.Fatal("expected the installed migration plan to match")
		}
		// Pin the changed bytes so the refusal must come from the database
		// comparison, before migrations or the owner-role warning.
		r.Migrations.PlanSHA256 = strings.Repeat("0", 64)
		raw, err := privateJSON(r)
		if err != nil {
			t.Fatal(err)
		}
		changed := cfg
		changed.RecoveryReceiptFile = filepath.Join(privateDir(t), "wrong-plan.json")
		changed.RecoveryReceiptSHA256 = sha256Hex(raw)
		writeSecret(t, changed.RecoveryReceiptFile, raw)
		wrong, err := LoadConfiguredReceipt(changed)
		if err != nil || wrong.Migrations != r.Migrations || wrong.CheckDatabase(t.Context(), db) != errStartup {
			t.Fatal("expected a valid receipt with a mismatched migration plan")
		}
		refuseScheduledStartup(t, binary, changed, scheduledDatabaseRefusal)
	})
	warning := (migrations.SecurityFloorObservation{Epoch: securityepoch.Current, Floor: floor}).Message()
	if warning != "" {
		warning += "\n"
	}
	t.Run("retired_conflict_"+strconv.Itoa(attempt), func(t *testing.T) {
		full := cfg
		r, err := LoadConfiguredReceipt(cfg)
		if err != nil || r.SourceKeys == nil || r.SourceExecutionKey != disposition || r.SourceKeys.ExecutionSigningPublicKey == "" || r.CheckDatabase(t.Context(), db) != nil {
			t.Fatal("expected a matching fenced receipt")
		}
		source := r.SourceKeys.ExecutionSigningPublicKey
		if disposition == SourceExecutionKeyCompromised {
			keys := cfg.ExecutionRetiredPublicKeys
			if allowed, err := r.ExecutionRetiredKeys(keys); err != nil || len(keys) != maxRetiredExecutionKeys || !slices.Equal(allowed, keys) || slices.Contains(allowed, source) {
				t.Fatal("unexpected compromised signer trust set")
			}
			full.ExecutionRetiredPublicKeys = append([]string{source}, keys[1:]...)
		} else {
			keys := otherPublicKeys(t, maxRetiredExecutionKeys)
			if allowed, err := r.ExecutionRetiredKeys(keys[:len(keys)-1]); err != nil || len(allowed) != len(keys) || allowed[len(keys)-1] != source {
				t.Fatal("expected the last available slot to retain the source key")
			}
			full.ExecutionRetiredPublicKeys = keys
		}
		if err := full.Validate(); err != nil {
			t.Fatal("expected a valid full retired key configuration", err)
		}
		material, got, err := loadInstallationKeys(full)
		if err != nil || got != r.Keys || r.CheckKeys([]byte(material.NodeCACertPEM), got.ExecutionSigningPublicKey) != nil {
			t.Fatal("retired key fixture changed the active authorities")
		}
		if retired, err := r.ExecutionRetiredKeys(full.ExecutionRetiredPublicKeys); err != errStartup || retired != nil {
			t.Fatal("expected a retired execution key conflict")
		}
		const conflict = "control plane failed: restored installation retired execution keys conflict with the restore receipt\n"
		refuseScheduledStartup(t, binary, full, warning+conflict)
	})
	if attempt > 0 {
		t.Run("stale_receipt_"+strconv.Itoa(attempt), func(t *testing.T) {
			stale := cfg
			stale.RecoveryReceiptFile = priorReceipt.RecoveryReceiptFile
			old, err := LoadConfiguredReceipt(priorReceipt)
			if err != nil || old.CheckConfig(stale) != nil || priorReceipt.RecoveryReceiptSHA256 == cfg.RecoveryReceiptSHA256 {
				t.Fatal("expected a valid previous receipt with a distinct pin")
			}
			refuseScheduledStartup(t, binary, stale, scheduledReceiptRefusal)
		})
		old, err := LoadConfiguredReceipt(priorReceipt)
		if err != nil {
			t.Fatal("missing previous recovery receipt")
		}
		current, err := LoadConfiguredReceipt(cfg)
		if err != nil || current.Keys.sharesKey(old.Keys) {
			t.Fatal("expected independent restore authorities")
		}

		t.Run("stale_pinned_receipt_"+strconv.Itoa(attempt), func(t *testing.T) {
			stale := cfg
			stale.RecoveryReceiptFile = priorReceipt.RecoveryReceiptFile
			stale.RecoveryReceiptSHA256 = priorReceipt.RecoveryReceiptSHA256
			r, err := LoadConfiguredReceipt(stale)
			if err != nil || r.Keys != old.Keys || r.CheckDatabase(t.Context(), db) != nil {
				t.Fatal("previous pinned receipt failed before the installed key check")
			}
			material, got, err := loadInstallationKeys(stale)
			if err != nil || got != current.Keys || len(stale.NodeCAVerifyCertFiles) != 0 {
				t.Fatal("expected only the current restore authorities")
			}
			ca := []byte(material.NodeCACertPEM)
			if current.CheckKeySet(ca, nil, got.ExecutionSigningPublicKey) != nil || r.CheckKeySet(ca, nil, got.ExecutionSigningPublicKey) != errStartup {
				t.Fatal("expected the installed keys to match only the current receipt")
			}
			refuseScheduledStartup(t, binary, stale, warning+keyRefusal)
		})

		// Substitute only one usable authority from the previous restore.
		for _, name := range []string{"stale_ca_", "stale_execution_"} {
			t.Run(name+strconv.Itoa(attempt), func(t *testing.T) {
				mixed := cfg
				want := current.Keys
				if name == "stale_ca_" {
					mixed.NodeCACertFile, mixed.NodeCAKeyFile = priorReceipt.NodeCACertFile, priorReceipt.NodeCAKeyFile
					want = old.Keys
					want.ExecutionSigningPublicKey = current.Keys.ExecutionSigningPublicKey
				} else {
					mixed.ExecutionSigningKeyFile = priorReceipt.ExecutionSigningKeyFile
					want.ExecutionSigningPublicKey = old.Keys.ExecutionSigningPublicKey
				}
				r, err := LoadConfiguredReceipt(mixed)
				if err != nil || r.Keys != current.Keys || r.CheckDatabase(t.Context(), db) != nil {
					t.Fatal("mixed authority fixture failed before the installed key check")
				}
				material, got, err := loadInstallationKeys(mixed)
				if err != nil || got != want || r.CheckKeys([]byte(material.NodeCACertPEM), got.ExecutionSigningPublicKey) == nil {
					t.Fatal("expected exactly one mismatched authority")
				}
				refuseScheduledStartup(t, binary, mixed, warning+keyRefusal)
			})
		}
	}

	refusalChecks := time.Since(refusalStart)
	var original scheduledSourceNode
	var enrollmentStart, enrolled time.Time
	started, ready := probeScheduledStartup(t, binary, fresh.configPath, cfg, roots, now, floor, func(ctx context.Context, client *http.Client, transport *http.Transport) {
		enrollmentStart = time.Now()
		original = scheduledEnrollment(t, ctx, db, prior, cfg, client, transport)
		enrolled = time.Now()
	})
	checked := time.Now()
	if attempt == 1 {
		t.Run("source_compromise", func(t *testing.T) {
			candidate := filepath.Join(privateDir(t), "review.json")
			result, err := exec.CommandContext(t.Context(), recovery, "prepare-source-key-compromise", "--config", fresh.configPath, "--output", candidate).Output()
			var change SourceKeyChange
			if err != nil || strictJSON(result, &change) != nil || change.PreviousSHA256 != cfg.RecoveryReceiptSHA256 {
				t.Fatal("receipt preparation", err)
			}
			next := cfg
			next.RecoveryReceiptFile = candidate
			refuseScheduledStartup(t, binary, next, scheduledReceiptRefusal)
			next.RecoveryReceiptSHA256 = change.ProposedSHA256
			r, err := LoadConfiguredReceipt(next)
			if err != nil || r.SourceExecutionKey != SourceExecutionKeyCompromised || r.CheckDatabase(t.Context(), db) != nil {
				t.Fatal("replacement receipt", err)
			}
			bad := next
			bad.ExecutionRetiredPublicKeys = []string{r.SourceKeys.ExecutionSigningPublicKey}
			refuseScheduledStartup(t, binary, bad, warning+"control plane failed: restored installation retired execution keys conflict with the restore receipt\n")
			path := filepath.Join(privateDir(t), "reviewed.json")
			raw, err := json.Marshal(next)
			if err != nil {
				t.Fatal(err)
			}
			writeSecret(t, path, raw)
			probeScheduledStartup(t, binary, path, next, roots, time.Now(), floor, func(context.Context, *http.Client, *http.Transport) {})
		})
	}
	t.Run("ca_switch_"+strconv.Itoa(attempt), func(t *testing.T) {
		scheduledCASwitch(t, binary, fresh, db, prior, original, floor, warning)
	})
	return startupTiming{started: started, ready: ready, enrollmentStart: enrollmentStart, enrolled: enrolled, checked: checked, refusalChecks: refusalChecks}
}

func probeScheduledStartup(t *testing.T, binary, path string, cfg config.Config, roots *x509.CertPool, now time.Time, floor int, probe func(context.Context, *http.Client, *http.Transport)) (started, ready time.Time) {
	t.Helper()
	receipt, err := LoadConfiguredReceipt(cfg)
	if err != nil {
		t.Fatal(err)
	}
	due := 0
	if receipt.Mode == ModeTakeover {
		due = 1
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp4", cfg.Listen)
		},
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	// The outer deadline also bounds shutdown if the child ignores Interrupt.
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "--config", path)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	started = time.Now()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	defer func() {
		if done == nil {
			return
		}
		if err := cmd.Process.Signal(os.Interrupt); err != nil {
			cancel()
			t.Error("could not stop restored control plane", err)
		}
		if err := <-done; err != nil {
			t.Error("restored control plane shutdown", err)
		}
		// Wait joined the stderr copier. Never print child diagnostics.
		log := stderr.String()
		if strings.Count(log, "#shapeboxauthorityrotationdue") != due {
			t.Error("wrong takeover startup warning count")
		}
		want := 0
		if floor > securityepoch.Current {
			want = 1
			warning := migrations.SecurityFloorObservation{Epoch: securityepoch.Current, Floor: floor}
			if !strings.Contains(warning.Message(), "report only") || !strings.Contains(log, warning.Message()+"\n") {
				t.Error("missing restored release floor warning")
			}
		}
		if strings.Count(log, migrations.BelowSecurityFloorCode) != want {
			t.Error("unexpected restored release floor warning count")
		}
		t.Logf("compiled epoch=%d restored floor=%d warnings=%d", securityepoch.Current, floor, strings.Count(log, migrations.BelowSecurityFloorCode))
	}()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	deadline := time.NewTimer(25 * time.Second)
	defer deadline.Stop()
	for {
		select {
		case err := <-done:
			done = nil
			t.Fatal("restored control plane exited before readiness", err)
		case <-deadline.C:
			t.Fatal("restored control plane readiness timeout")
		case <-tick.C:
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.ExternalOrigin+"/readyz", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.Do(req)
			if err != nil {
				continue
			}
			body, err := io.ReadAll(io.LimitReader(resp.Body, 256))
			resp.Body.Close()
			if err != nil || resp.StatusCode != http.StatusOK || string(body) != "{\"status\":\"ready\"}\n" {
				t.Fatal("unexpected restored control plane readiness response", resp.StatusCode, err)
			}
			if ready.IsZero() {
				ready = time.Now()
			}
			if !restoredFloorMetrics(t, ctx, cfg.Metrics.Listen, floor, now, due) {
				continue
			}
			probe(ctx, client, transport)
			return
		}
	}
}

// The initial gauges are zero. Require a completed database snapshot even
// when both expected values are zero. Retry only while the snapshot is pending.
func restoredFloorMetrics(t *testing.T, ctx context.Context, address string, floor int, started time.Time, due int) bool {
	t.Helper()
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+address+"/metrics", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(req)
	if err != nil {
		t.Fatal("restored metrics unavailable", err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil || response.StatusCode != http.StatusOK || len(data) >= 1<<20 {
		t.Fatal("invalid restored metrics response")
	}
	values := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		if key, value, ok := strings.Cut(line, " "); ok {
			values[key] = value
		}
	}
	stamp, err := strconv.ParseFloat(values["shapebox_observability_snapshot_timestamp_seconds"], 64)
	if err != nil || !(stamp >= float64(started.Unix()) && stamp <= float64(time.Now().Unix())) {
		return false
	}
	if values["shapebox_authority_rotation_due"] != strconv.Itoa(due) {
		t.Fatal("wrong takeover rotation gauge")
	}
	if values["shapebox_release_security_epoch"] != strconv.Itoa(securityepoch.Current) || values["shapebox_release_security_floor"] != strconv.Itoa(floor) {
		t.Fatal("restored release metrics differ from binary or archived floor")
	}
	return true
}
