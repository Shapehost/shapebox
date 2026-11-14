//go:build linux

package main

import (
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/guestpreview"
	"strings"
	"testing"
	"time"
)

func TestProofRequestsAreExactAndPurposeBound(t *testing.T) {
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	s, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	i := guestpreview.Identity{Runtime: guestpreview.Runtime{ProjectID: strings.Repeat("1", 32), MachineID: strings.Repeat("2", 32), AssignmentID: strings.Repeat("3", 32), StartOperationID: strings.Repeat("4", 32), StartCommandSHA256: strings.Repeat("5", 64), NodeID: "node-1", NodeGenerationSHA256: strings.Repeat("6", 64), MachineGeneration: 1, AssignmentEpoch: 1}, Target: guestpreview.Target{Port: 8080, Protocol: guestpreview.ProtocolHTTP}, Epochs: guestpreview.Epochs{GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: strings.Repeat("7", 32)}, RouteID: strings.Repeat("8", 32), AttachmentID: strings.Repeat("9", 32)}
	now := time.Now().UTC()
	for _, mode := range []string{"http", "lease", "reject-port", "reject-epoch", "reject-start", "reject-stale"} {
		w, e := prepare(input{Mode: mode, Identity: &i}, s, now)
		if e != nil || executiongrant.VerifyPreviewOpen(s.PublicKey(), w.Grant, w.Open, now) != nil {
			t.Fatal(mode, e)
		}
		want := i
		switch mode {
		case "reject-port":
			want.Port = 8081
		case "reject-epoch":
			want.AgentEpoch = strings.Repeat("0", 32)
		case "reject-start":
			want.StartCommandSHA256 = strings.Repeat("0", 64)
		}
		if w.Open.Identity != want {
			t.Fatal("changed unintended identity")
		}
		if mode == "lease" {
			if !w.Open.ExpiresAt.Equal(now.Add(2*time.Second)) || !w.Renew.ExpiresAt.Equal(now.Add(5*time.Second)) || executiongrant.VerifyPreviewRenew(s.PublicKey(), w.RenewGrant, w.Renew, now) != nil {
				t.Fatal("lease")
			}
		}
	}
	if _, e := prepare(input{Mode: "arbitrary", Identity: &i}, s, now); e == nil {
		t.Fatal("unknown mode")
	}
	if _, e := prepare(input{Mode: "discover", Identity: &i}, s, now); e == nil {
		t.Fatal("invalid discovery")
	}
}
func TestStrictProofInput(t *testing.T) {
	for _, raw := range []string{`{"mode":"http","url":"http://example.com"}`, `{} {}`, `no-json`} {
		var in input
		if strict([]byte(raw), &in) == nil {
			t.Fatal("invalid input")
		}
	}
}
