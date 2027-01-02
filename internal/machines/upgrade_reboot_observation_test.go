package machines

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestRebootObservationScope(t *testing.T) {
	s := RebootObservationScope{
		Node: strings.Repeat("a", 32), Schema: "control_plane_1", Certificate: [32]byte{1},
		InstallSHA256: upgradeHistoryHash([]byte("install")), IssuerHeadSHA256: upgradeHistoryHash([]byte("head")),
		AuthorizationSHA256: upgradeHistoryHash([]byte("envelope")), SourceGeneration: upgradeHistoryHash([]byte("generation")),
		CertificateExpires: time.Now().UTC().Add(time.Hour),
	}
	if !s.Valid() {
		t.Fatal("valid observation scope refused")
	}
	for name, change := range map[string]func(*RebootObservationScope){
		"node":         func(p *RebootObservationScope) { p.Node = "" },
		"schema":       func(p *RebootObservationScope) { p.Schema = "a,b" },
		"temporary":    func(p *RebootObservationScope) { p.Schema = "pg_temp_3" },
		"installation": func(p *RebootObservationScope) { p.InstallSHA256 = "" },
		"issuer":       func(p *RebootObservationScope) { p.IssuerHeadSHA256 = "" },
		"grant":        func(p *RebootObservationScope) { p.AuthorizationSHA256 = strings.Repeat("A", 64) },
		"generation":   func(p *RebootObservationScope) { p.SourceGeneration = "short" },
		"certificate":  func(p *RebootObservationScope) { p.Certificate = [32]byte{} },
		"expiry":       func(p *RebootObservationScope) { p.CertificateExpires = time.Time{} },
	} {
		bad := s
		change(&bad)
		if bad.Valid() {
			t.Errorf("accepted invalid %s", name)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := ReadRebootObservation(ctx, new(sql.DB), s); !errors.Is(err, context.Canceled) || !reflect.DeepEqual(got, RebootObservation{}) {
		t.Fatal("cancelled observation returned data or lost cancellation")
	}
}

func TestRebootObservationGrant(t *testing.T) {
	at := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	g := rebootObservedGrant{issued: at.Add(-time.Minute), expires: at.Add(time.Minute)}
	r := RebootObservation{At: at, Heartbeat: at.Add(-time.Second), Generation: "source"}
	if !g.matches(r, "source") || g.matches(r, "other") {
		t.Fatal("unexpected open grant projection")
	}
	expired := g
	expired.expires = at
	if expired.matches(r, "source") {
		t.Fatal("stale authorization accepted")
	}
	g.reason, g.voided = "generation_changed", sql.NullTime{Time: r.Heartbeat, Valid: true}
	if g.matches(r, "source") || !g.matches(r, "other") {
		t.Fatal("generation invalidation mismatch")
	}
	for _, reason := range []string{"uncordoned", "placement", ""} {
		bad := g
		bad.reason = reason
		if bad.matches(r, "other") {
			t.Fatal("unrelated void accepted")
		}
	}
	for _, when := range []time.Time{r.Heartbeat.Add(-time.Microsecond), at.Add(time.Microsecond)} {
		g.voided.Time = when
		if g.matches(r, "other") {
			t.Fatal("unrelated invalidation time")
		}
	}
}
