package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/previewgateway"
)

// SEC-74 follow-up (#708 review): a reload refuses a pair whose leaf is
// expired (NotAfter <= now) or not yet valid (NotBefore > now) at the
// injected clock. The served pair stays (real handshake), the refusal is
// logged once per content and reload_failing goes to 1, so the existing
// reload alert fires.
func TestSEC74ReloadRefusesExpiredCertificate(t *testing.T) {
	e := newPreviewEnv(t)
	now := e.now
	m := clockedMetrics(t, &now)
	m.previewCert.now = func() time.Time { return e.now }
	good := e.wildcard(t, 10)
	e.write(t, good)
	c := e.certificates(t)
	reportPreviewCertificate(&bytes.Buffer{}, m, c, e.now)
	addr := e.serve(t, c)
	// Valid for 30 more days by the real clock; the injected clock is
	// exactly at its NotAfter, which is already expired.
	stale := e.wildcard(t, 30)
	e.write(t, stale)
	e.now = stale.notAfter
	changed, err := c.Reload()
	if changed || err == nil || !strings.Contains(err.Error(), "expired at "+stale.notAfter.UTC().Format(time.RFC3339)) {
		t.Fatalf("expired renewal: changed %v err %v", changed, err)
	}
	e.wantServed(t, addr, good, "after refused expired renewal")
	if s := c.Status(); !s.Failing || !s.LastFailure.Equal(e.now) || !s.NotAfter.Equal(good.notAfter) {
		t.Fatalf("status %+v", s)
	}
	if v := gaugeValue(t, exposition(t, m), "agents_cloud_preview_certificate_reload_failing"); v != 1 {
		t.Fatal("reload_failing", v)
	}
	want := "Warning: preview TLS reload refused, still serving " + previewgateway.ShortID(c.Current()) + ": new preview TLS certificate "
	if log := e.log.String(); strings.Count(log, "reload refused") != 1 || !strings.Contains(log, want) || !strings.Contains(log, "expired at") {
		t.Fatalf("log %q", log)
	}
	for i := 0; i < 3; i++ {
		e.now = e.now.Add(time.Minute)
		if changed, _ := c.Reload(); changed {
			t.Fatal("expired renewal served later")
		}
	}
	if strings.Count(e.log.String(), "reload refused") != 1 || !c.Status().Failing {
		t.Fatalf("repeated refusal: %q %+v", e.log.String(), c.Status())
	}
	e.wantServed(t, addr, good, "after repeated refusal")
	// A valid renewal is then accepted and clears the failure.
	renewed := e.wildcard(t, 90)
	e.write(t, renewed)
	if changed, err := c.Reload(); !changed || err != nil {
		t.Fatal("valid renewal", changed, err)
	}
	e.wantServed(t, addr, renewed, "after valid renewal")
	if v := gaugeValue(t, exposition(t, m), "agents_cloud_preview_certificate_reload_failing"); v != 0 || c.Status().Failing {
		t.Fatal("reload_failing after a valid renewal", v)
	}
}

// A pair that is not yet valid is refused until the clock reaches its
// NotBefore; the same files are then served without being rewritten, and
// the refusal was logged once.
func TestSEC74ReloadRefusesNotYetValidCertificate(t *testing.T) {
	e := newPreviewEnv(t)
	good := e.wildcard(t, 10)
	e.write(t, good)
	c := e.certificates(t)
	addr := e.serve(t, c)
	notBefore := e.now.Add(time.Hour)
	early := makePreviewPairValid(t, nil, notBefore, e.now.Add(90*day), "*.apps.preview.test")
	e.write(t, early)
	changed, err := c.Reload()
	if changed || err == nil || !strings.Contains(err.Error(), "is not valid before "+notBefore.UTC().Format(time.RFC3339)) {
		t.Fatalf("not-yet-valid renewal: changed %v err %v", changed, err)
	}
	e.wantServed(t, addr, good, "after refused not-yet-valid renewal")
	if s := c.Status(); !s.Failing || !s.LastFailure.Equal(e.now) {
		t.Fatalf("status %+v", s)
	}
	e.now = notBefore.Add(-time.Second)
	if changed, _ := c.Reload(); changed {
		t.Fatal("served a second before NotBefore")
	}
	e.wantServed(t, addr, good, "a second before NotBefore")
	e.now = notBefore
	if changed, err := c.Reload(); !changed || err != nil {
		t.Fatal("not served at NotBefore", changed, err)
	}
	e.wantServed(t, addr, early, "at NotBefore")
	if s := c.Status(); s.Failing || !s.NotAfter.Equal(early.notAfter) || !s.LastSuccess.Equal(notBefore) {
		t.Fatalf("status %+v", s)
	}
	if log := e.log.String(); strings.Count(log, "reload refused") != 1 || !strings.Contains(log, "is not valid before") || !strings.Contains(log, " reloaded ") {
		t.Fatalf("log %q", log)
	}
}

// Startup is unchanged: an expired or not-yet-valid pair is served with a
// warning, not refused.
func TestSEC74StartupWithInvalidPeriodOnlyWarns(t *testing.T) {
	for _, k := range []struct {
		name string
		pair func(e *previewEnv) previewPair
		warn string
	}{
		{"expired", func(e *previewEnv) previewPair { return e.wildcard(t, -1) }, "Warning: preview TLS certificate expired at"},
		{"not yet valid", func(e *previewEnv) previewPair {
			return makePreviewPairValid(t, nil, e.now.Add(time.Hour), e.now.Add(90*day), "*.apps.preview.test")
		}, ""},
	} {
		t.Run(k.name, func(t *testing.T) {
			e := newPreviewEnv(t)
			pair := k.pair(e)
			e.write(t, pair)
			c := e.certificates(t)
			addr := e.serve(t, c)
			e.wantServed(t, addr, pair, "startup")
			var out bytes.Buffer
			reportPreviewCertificate(&out, nil, c, e.now)
			if (k.warn == "") != (out.Len() == 0) || !strings.Contains(out.String(), k.warn) || c.Status().Failing || e.log.String() != "" {
				t.Fatalf("startup output %q log %q status %+v", out.String(), e.log.String(), c.Status())
			}
		})
	}
}
