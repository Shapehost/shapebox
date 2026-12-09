package main

import (
	"github.com/shapehost/shapebox/internal/guestpty"
	"strings"
	"testing"
)

func TestConfigurationRejectsForeignOriginAndIdentity(t *testing.T) {
	good := config{Origin: "https://127.0.0.1:8443", CA: "/private/tls.pem", Password: "test-only", Project: strings.Repeat("a", 32), Machine: strings.Repeat("b", 32), Generation: 2}
	if validateConfig(good) != nil {
		t.Fatal("valid lab configuration")
	}
	for _, origin := range []string{"http://127.0.0.1:8443", "https://other.test:8443", "https://user@127.0.0.1:8443", "https://127.0.0.1:8443/?token=x"} {
		bad := good
		bad.Origin = origin
		if validateConfig(bad) == nil {
			t.Fatal("accepted", origin)
		}
	}
	bad := good
	bad.Generation = 1
	if validateConfig(bad) == nil {
		t.Fatal("old generation")
	}
	bad = good
	bad.Machine = "../other"
	if validateConfig(bad) == nil {
		t.Fatal("invalid identity")
	}
}

func TestInputAcknowledgementRejectsUnknownAndMismatches(t *testing.T) {
	good := guestpty.Result{Version: guestpty.Version, SessionID: strings.Repeat("a", 32), AgentEpoch: strings.Repeat("b", 32), RequestSHA256: strings.Repeat("c", 64), Status: "running", NextSequence: 2}
	if validateInputAck(good, good.SessionID, good.AgentEpoch, 2) != nil {
		t.Fatal("valid ACK")
	}
	cases := []func(*guestpty.Result){func(r *guestpty.Result) { r.Status = "unknown"; r.ErrorCode = "outcome_unknown" }, func(r *guestpty.Result) { r.SessionID = strings.Repeat("d", 32) }, func(r *guestpty.Result) { r.AgentEpoch = strings.Repeat("e", 32) }, func(r *guestpty.Result) { r.NextSequence = 1 }, func(r *guestpty.Result) { r.RequestSHA256 = "bad" }, func(r *guestpty.Result) { r.Closed = true }, func(r *guestpty.Result) { r.ErrorCode = "io_failed" }}
	for i, mutate := range cases {
		bad := good
		mutate(&bad)
		if validateInputAck(bad, good.SessionID, good.AgentEpoch, 2) == nil {
			t.Fatalf("accepted malformed ACK %d", i)
		}
	}
}
func TestCloseAcknowledgementRequiresActualClosure(t *testing.T) {
	for _, r := range []guestpty.Result{{Status: "unknown", ErrorCode: "outcome_unknown"}, {Status: "running"}, {Status: "closed"}, {Status: "exited"}, {Status: "closed", Closed: true, ErrorCode: "io_failed"}} {
		if validateCloseAck(r) == nil {
			t.Fatalf("accepted unconfirmed close %+v", r)
		}
	}
	if validateCloseAck(guestpty.Result{Status: "closed", Closed: true}) != nil {
		t.Fatal("valid close")
	}
}
