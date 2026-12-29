package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/cprecovery"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/metrics"
	"github.com/shapehost/shapebox/internal/metrics/rulecheck"
	"github.com/shapehost/shapebox/internal/nodepki"
)

const day = 24 * time.Hour

// testAuthority is a node CA created at a fixed time (so its not-after is
// known: one calendar year later) and a fresh execution key. It is a one-year
// CA, the kind made before the OPS-05 K3 three-year default and still loaded
// by existing installations; the gauges and alerts read whatever date the
// loaded CA has.
type testAuthority struct {
	state    authorityState
	caPEM    []byte
	created  time.Time
	notAfter time.Time
	keyID    string
}

func newTestAuthority(t *testing.T, created time.Time) testAuthority {
	t.Helper()
	caPEM, keyPEM, err := nodepki.CreateCAValidFor(created, 1)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := nodepki.NewIssuer(caPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	execKey, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := executiongrant.NewSigner(execKey)
	if err != nil {
		t.Fatal(err)
	}
	return testAuthority{state: newAuthorityState(issuer, caPEM, signer.KeyID(), nil), caPEM: caPEM, created: created, notAfter: created.AddDate(1, 0, 0), keyID: signer.KeyID()}
}

// clockedMetrics returns control-plane metrics whose authority gauges read
// *now instead of the wall clock.
func clockedMetrics(t *testing.T, now *time.Time) *controlPlaneMetrics {
	t.Helper()
	m, err := newControlPlaneMetrics()
	if err != nil {
		t.Fatal(err)
	}
	m.authority.now = func() time.Time { return *now }
	return m
}

func exposition(t *testing.T, m *controlPlaneMetrics) map[string]float64 {
	t.Helper()
	exp, err := metrics.ParseText(strings.NewReader(scrape(t, m)))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]float64{}
	for _, s := range exp.Samples {
		out[s.Key()] = s.Value
	}
	return out
}

func gaugeValue(t *testing.T, values map[string]float64, key string) float64 {
	t.Helper()
	v, ok := values[key]
	if !ok {
		t.Fatalf("%s not exposed", key)
	}
	return v
}

func TestAuthorityMetricsFromLoadedCA(t *testing.T) {
	created := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	a := newTestAuthority(t, created)
	if !a.notAfter.Equal(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("fixture not-after %s", a.notAfter)
	}
	now := a.notAfter.Add(-59 * day)
	m := clockedMetrics(t, &now)
	m.authority.set(a.state)
	v := exposition(t, m)
	if got := gaugeValue(t, v, "shapebox_node_ca_not_after_timestamp_seconds"); got != float64(a.notAfter.Unix()) {
		t.Fatalf("not_after = %v, want %d (seconds)", got, a.notAfter.Unix())
	}
	if got := gaugeValue(t, v, "shapebox_node_ca_remaining_seconds"); got != (59 * day).Seconds() {
		t.Fatalf("remaining = %v, want %v (seconds)", got, (59 * day).Seconds())
	}
	if got := gaugeValue(t, v, "shapebox_node_ca_can_issue_node_certificate"); got != 1 {
		t.Fatalf("can_issue = %v, want 1", got)
	}
	// Remaining follows the injected clock at scrape time, without a refresh.
	now = now.Add(10 * day)
	if got := gaugeValue(t, exposition(t, m), "shapebox_node_ca_remaining_seconds"); got != (49 * day).Seconds() {
		t.Fatalf("remaining after 10 days = %v, want %v", got, (49 * day).Seconds())
	}
	sum := sha256.Sum256(a.caPEM)
	caHash := hex.EncodeToString(sum[:])
	for _, key := range []string{
		`shapebox_authority_key_info{authority="node_ca",sha256_prefix="` + caHash[:12] + `"}`,
		`shapebox_authority_key_info{authority="execution_signing",sha256_prefix="` + a.keyID[:12] + `"}`,
	} {
		if got := gaugeValue(t, v, key); got != 1 {
			t.Fatalf("%s = %v", key, got)
		}
	}
	// Only prefixes of public hashes appear: no PEM, no full hash.
	out := scrape(t, m)
	for _, leak := range []string{"BEGIN", caHash, a.keyID, strings.TrimSpace(string(a.caPEM))} {
		if strings.Contains(out, leak) {
			t.Fatalf("exposition carries %.40q", leak)
		}
	}
}

func TestAuthorityCoverBoundary(t *testing.T) {
	a := newTestAuthority(t, time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC))
	for _, c := range []struct {
		name      string
		at        time.Time
		remaining float64
		canIssue  float64
	}{
		{"one second before the last hour", a.notAfter.Add(-time.Hour - time.Second), 3601, 1},
		{"exactly one hour left", a.notAfter.Add(-time.Hour), 3600, 0},
		{"half an hour left", a.notAfter.Add(-30 * time.Minute), 1800, 0},
		{"expired", a.notAfter.Add(time.Second), -1, 0},
		{"not yet valid", a.created.Add(-2 * time.Minute), float64(a.notAfter.Sub(a.created.Add(-2*time.Minute)) / time.Second), 0},
	} {
		now := c.at
		m := clockedMetrics(t, &now)
		m.authority.set(a.state)
		v := exposition(t, m)
		if got := gaugeValue(t, v, "shapebox_node_ca_remaining_seconds"); got != c.remaining {
			t.Errorf("%s: remaining = %v, want %v", c.name, got, c.remaining)
		}
		if got := gaugeValue(t, v, "shapebox_node_ca_can_issue_node_certificate"); got != c.canIssue {
			t.Errorf("%s: can_issue = %v, want %v", c.name, got, c.canIssue)
		}
		// The gauge is the issuer's own rule.
		if want := a.state.nodeCA.CanCover(now); (c.canIssue == 1) != want {
			t.Errorf("%s: gauge disagrees with Issuer.CanCover = %v", c.name, want)
		}
	}
}

// alertExpr evaluates the simple `metric OP constant` form the authority
// rules use, so the rule thresholds are checked against values the control
// plane really exports (units included), not only synthetic promtool series.
var alertExpr = regexp.MustCompile(`^([a-z_]+) (<|==) ([0-9]+(?: \* [0-9]+)*)$`)

func authorityAlertsFiring(t *testing.T, rules []rulecheck.Rule, values map[string]float64) []string {
	t.Helper()
	return alertsFiring(t, rules, values, "ShapeboxNodeCA")
}

// alertsFiring evaluates the rules whose name starts with prefix.
func alertsFiring(t *testing.T, rules []rulecheck.Rule, values map[string]float64, prefix string) []string {
	t.Helper()
	var firing []string
	for _, r := range rules {
		if !strings.HasPrefix(r.Alert, prefix) {
			continue
		}
		m := alertExpr.FindStringSubmatch(strings.TrimSpace(r.Expr))
		if m == nil {
			t.Fatalf("%s: expression %q is not of the form `metric OP constant`", r.Alert, r.Expr)
		}
		threshold := 1.0
		for _, f := range strings.Split(m[3], " * ") {
			n, err := strconv.ParseFloat(f, 64)
			if err != nil {
				t.Fatal(err)
			}
			threshold *= n
		}
		v := gaugeValue(t, values, m[1])
		if (m[2] == "<" && v < threshold) || (m[2] == "==" && v == threshold) {
			firing = append(firing, r.Alert)
		}
	}
	return firing
}

func TestAuthorityAlertRulesOnExportedValues(t *testing.T) {
	rules, err := rulecheck.ParseFile("../../packaging/prometheus/control-plane-alerts.yml")
	if err != nil {
		t.Fatal(err)
	}
	a := newTestAuthority(t, time.Date(2026, 5, 10, 8, 0, 0, 0, time.UTC))
	for _, c := range []struct {
		name  string
		state authorityState
		at    time.Time
		want  string
	}{
		{"fresh CA", a.state, a.created, ""},
		{"61 days left", a.state, a.notAfter.Add(-61 * day), ""},
		{"exactly 60 days left", a.state, a.notAfter.Add(-60 * day), ""},
		{"59 days left", a.state, a.notAfter.Add(-59 * day), "ShapeboxNodeCAExpiring"},
		{"exactly 14 days left", a.state, a.notAfter.Add(-14 * day), "ShapeboxNodeCAExpiring"},
		{"13 days left", a.state, a.notAfter.Add(-13 * day), "ShapeboxNodeCAExpiring ShapeboxNodeCAExpiryCritical"},
		{"just covers a certificate", a.state, a.notAfter.Add(-time.Hour - time.Second), "ShapeboxNodeCAExpiring ShapeboxNodeCAExpiryCritical"},
		{"past cover", a.state, a.notAfter.Add(-time.Hour), "ShapeboxNodeCAExpiring ShapeboxNodeCAExpiryCritical ShapeboxNodeCACannotIssue"},
		{"expired", a.state, a.notAfter.Add(day), "ShapeboxNodeCAExpiring ShapeboxNodeCAExpiryCritical ShapeboxNodeCACannotIssue"},
		{"not yet valid", a.state, a.created.Add(-time.Hour), "ShapeboxNodeCACannotIssue"},
		{"no node CA configured", authorityState{executionKeyID: a.keyID}, a.notAfter, ""},
	} {
		now := c.at
		m := clockedMetrics(t, &now)
		m.authority.set(c.state)
		if got := strings.Join(authorityAlertsFiring(t, rules, exposition(t, m)), " "); got != c.want {
			t.Errorf("%s: firing %q, want %q", c.name, got, c.want)
		}
	}
	n := 0
	for _, r := range rules {
		if strings.HasPrefix(r.Alert, "ShapeboxNodeCA") {
			n++
		}
	}
	if n != 3 {
		t.Fatalf("%d node CA rules, want 3", n)
	}
}

func TestAuthorityMetricsWithoutNodeCA(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	m := clockedMetrics(t, &now)
	// Before the material is loaded, and with no node CA, the gauges are NaN
	// (never below a threshold) and no node_ca info series exists.
	for _, s := range []*authorityState{nil, {executionKeyID: strings.Repeat("ab", 32)}} {
		if s != nil {
			m.authority.set(*s)
		}
		v := exposition(t, m)
		for _, name := range []string{"shapebox_node_ca_not_after_timestamp_seconds", "shapebox_node_ca_remaining_seconds", "shapebox_node_ca_can_issue_node_certificate"} {
			if got := gaugeValue(t, v, name); !math.IsNaN(got) {
				t.Fatalf("%s = %v without a node CA, want NaN", name, got)
			}
		}
		for key := range v {
			if strings.Contains(key, `authority="node_ca"`) {
				t.Fatalf("node CA info without a node CA: %s", key)
			}
		}
	}
	if gaugeValue(t, exposition(t, m), `shapebox_authority_key_info{authority="execution_signing",sha256_prefix="abababababab"}`) != 1 {
		t.Fatal("execution key info missing")
	}
	if len(authorityWarnings(authorityState{}, now)) != 0 {
		t.Fatal("warning without a node CA")
	}
}

// Loading other material (a restart with a replaced CA, the only "reload"
// the control plane has) replaces every value and the old info series.
func TestAuthorityMetricsReplacedOnReload(t *testing.T) {
	first := newTestAuthority(t, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	second := newTestAuthority(t, time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC))
	now := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	m := clockedMetrics(t, &now)
	var log bytes.Buffer
	reportAuthority(&log, m, first.state, now)
	if gaugeValue(t, exposition(t, m), "shapebox_node_ca_not_after_timestamp_seconds") != float64(first.notAfter.Unix()) {
		t.Fatal("first CA not exported")
	}
	reportAuthority(&log, m, second.state, now)
	v := exposition(t, m)
	if got := gaugeValue(t, v, "shapebox_node_ca_not_after_timestamp_seconds"); got != float64(second.notAfter.Unix()) {
		t.Fatalf("not_after after reload = %v, want %d", got, second.notAfter.Unix())
	}
	if got := gaugeValue(t, v, "shapebox_node_ca_remaining_seconds"); got != second.notAfter.Sub(now).Seconds() {
		t.Fatalf("remaining after reload = %v", got)
	}
	oldSum := sha256.Sum256(first.caPEM)
	newSum := sha256.Sum256(second.caPEM)
	for key := range v {
		if strings.Contains(key, hex.EncodeToString(oldSum[:])[:12]) || strings.Contains(key, first.keyID[:12]) {
			t.Fatalf("stale info series after reload: %s", key)
		}
	}
	gaugeValue(t, v, `shapebox_authority_key_info{authority="node_ca",sha256_prefix="`+hex.EncodeToString(newSum[:])[:12]+`"}`)
	gaugeValue(t, v, `shapebox_authority_key_info{authority="execution_signing",sha256_prefix="`+second.keyID[:12]+`"}`)
	// The first CA had 42 days left at now, the second about ten months.
	if lines := strings.Count(log.String(), "\n"); lines != 1 || !strings.Contains(log.String(), "expires in 42 days") {
		t.Fatalf("startup log %q, want one warning for the first CA only", log.String())
	}
}

func TestAuthorityStartupWarning(t *testing.T) {
	a := newTestAuthority(t, time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC))
	sum := sha256.Sum256(a.caPEM)
	prefix := hex.EncodeToString(sum[:])[:12]
	for _, c := range []struct {
		name string
		at   time.Time
		want string
	}{
		{"fresh", a.created, ""},
		{"exactly 60 days left", a.notAfter.Add(-60 * day), ""},
		{"one second under 60 days", a.notAfter.Add(-60*day + time.Second), "expires in 59 days (not after 2027-02-01T00:00:00Z)"},
		{"13 days left", a.notAfter.Add(-13 * day), "expires in 13 days"},
		{"just covers a certificate", a.notAfter.Add(-time.Hour - time.Second), "expires in 0 days"},
		{"past cover", a.notAfter.Add(-time.Hour), "cannot cover a node certificate"},
		{"expired", a.notAfter.Add(day), "cannot cover a node certificate"},
	} {
		var log bytes.Buffer
		// Warnings are logged with metrics disabled too.
		reportAuthority(&log, nil, a.state, c.at)
		out := log.String()
		if c.want == "" {
			if out != "" {
				t.Errorf("%s: unexpected warning %q", c.name, out)
			}
			continue
		}
		if strings.Count(out, "\n") != 1 || !strings.Contains(out, c.want) || !strings.Contains(out, "node CA "+prefix) || strings.Contains(out, "BEGIN") {
			t.Errorf("%s: warning %q, want one line naming %s and containing %q", c.name, out, prefix, c.want)
		}
	}
}

func TestTakeoverRotationDue(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	a := newTestAuthority(t, now)
	m := clockedMetrics(t, &now)
	rules, err := rulecheck.ParseFile("../../packaging/prometheus/control-plane-alerts.yml")
	if err != nil {
		t.Fatal(err)
	}
	const metric = "shapebox_authority_rotation_due"
	if !math.IsNaN(gaugeValue(t, exposition(t, m), metric)) {
		t.Fatal("uninitialized rotation status")
	}
	takeover := &cprecovery.Receipt{Mode: cprecovery.ModeTakeover, Completed: true}
	for _, tc := range []struct {
		name             string
		receipt          *cprecovery.Receipt
		ca, signer, want bool
	}{
		{"ordinary", nil, true, true, false},
		{"takeover", takeover, true, true, true},
		{"ca only", takeover, true, false, true},
		{"signer only", takeover, false, true, true},
		// Defensive constructor control. Restore refuses a keyless backup.
		{"keyless", takeover, false, false, false},
		{"fenced", &cprecovery.Receipt{Mode: cprecovery.ModeFenced, Completed: true}, true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var issuer *nodepki.Issuer
			var pem []byte
			var key string
			if tc.ca {
				issuer = a.state.nodeCA
				pem = a.caPEM
			}
			if tc.signer {
				key = a.keyID
			}
			state := newAuthorityState(issuer, pem, key, tc.receipt)
			for _, sink := range []*controlPlaneMetrics{nil, m} {
				var log bytes.Buffer
				reportAuthority(&log, sink, state, now)
				if strings.Contains(log.String(), "#shapeboxauthorityrotationdue") != tc.want || strings.Contains(log.String(), a.keyID) || strings.Contains(log.String(), a.state.nodeCAHash) {
					t.Fatal("unexpected startup warning")
				}
			}
			m.authority.setRotationPhase("cut_over")
			values := exposition(t, m)
			want := 0.0
			if tc.want {
				want = 1
			}
			if got := gaugeValue(t, values, metric); got != want {
				t.Fatalf("rotation due %v want %v", got, want)
			}
			firing := alertsFiring(t, rules, values, "ShapeboxAuthorityRotationDue")
			if len(firing) != int(want) {
				t.Fatalf("takeover alert mismatch %v", firing)
			}
		})
	}
	state := newAuthorityState(a.state.nodeCA, a.caPEM, a.keyID, takeover)
	if got := authorityWarnings(state, a.notAfter); len(got) != 2 {
		t.Fatal("missing simultaneous expiry and takeover warnings")
	}
}
