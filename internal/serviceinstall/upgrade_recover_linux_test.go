package serviceinstall

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
)

func TestRecoveryWindow(t *testing.T) {
	at := time.Now().UTC()
	for _, tc := range []struct {
		name                       string
		budget, grant, certificate int
		ok                         bool
	}{
		{"exact", 240, 240, 240, true}, {"earlier", 290, 300, 301, true}, {"short", 239, 300, 300, false},
		{"expires", 280, 279, 300, false}, {"certificate", 280, 310, 279, false}, {"expired", -1, 310, 300, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			when := func(s int) time.Time { return at.Add(time.Duration(s) * time.Second) }
			ctx, cancel := context.WithDeadline(t.Context(), when(tc.budget))
			defer cancel()
			if ok := recoveryWindow(ctx, when(tc.grant), when(tc.certificate), at); ok != tc.ok {
				t.Fatalf("window accepted=%v", ok)
			}
			cancel()
			if recoveryWindow(ctx, when(tc.grant), when(tc.certificate), at) {
				t.Fatal("accepted cancellation")
			}
		})
	}
	if recoveryWindow(context.Background(), at.Add(time.Hour), at.Add(time.Hour), at) {
		t.Fatal("unbounded recovery")
	}
}

func TestRecoveryObservationBinding(t *testing.T) {
	now := time.Now().UTC()
	p := rebootHealthPins{Node: strings.Repeat("a", 32), Schema: "public", InstallSHA256: hash([]byte("install")), IssuerHeadSHA256: hash([]byte("issuer")), SourceGeneration: hash([]byte("generation")), Certificate: [32]byte{5}, CertificateExpires: now.Add(time.Hour)}
	auth := hash([]byte("authorization"))
	s := recoveryObservationScope(p, auth)
	if !s.Valid() || s.AuthorizationSHA256 != auth || s.Node != p.Node || s.Schema != p.Schema || s.InstallSHA256 != p.InstallSHA256 || s.IssuerHeadSHA256 != p.IssuerHeadSHA256 || s.SourceGeneration != p.SourceGeneration || s.Certificate != p.Certificate || s.CertificateExpires != p.CertificateExpires {
		t.Fatal("scope lost a pin")
	}
	when := func(n int) sql.NullTime {
		return sql.NullTime{Time: now.Add(time.Duration(n) * time.Second), Valid: true}
	}
	r := machines.RebootObservation{At: now, Heartbeat: now.Add(-time.Second), Sequence: 6, Epoch: 1, Generation: p.SourceGeneration, Invocation: "id", Capabilities: []byte("original capabilities"), Challenge: "challenge", Digest: "digest", Issued: when(-3), Expires: when(2), Accepted: when(-1), ValidUntil: when(45), Receipt: []byte("original receipt")}
	got := recoveryHealthRow(r)
	want := rebootHealthRow{now, r.Heartbeat, 6, 1, p.SourceGeneration, "id", r.Capabilities, "challenge", "digest", when(-3), when(2), when(-1), when(45), r.Receipt}
	if !reflect.DeepEqual(got, want) {
		t.Fatal("observation changed in transit")
	}
	b := rebootBaseline{6, 1, r.Heartbeat, now, hash(r.Capabilities), p.binding()}
	if !got.baseline(p, b) {
		t.Fatal("baseline refused")
	}
	got.capabilities = append(got.capabilities, ' ')
	if got.baseline(p, b) {
		t.Fatal("accepted modified capabilities")
	}
}

func TestRecoveryConsumesInvalidChannel(t *testing.T) {
	req := RebootRecovery{PlanPath: "/original/plan", RecoveryDir: "/recovery", ReleasesDir: "/releases", Schema: "public", CheckpointSHA256: hash([]byte("checkpoint")), OperatorIntentSHA256: hash([]byte("intent")), DecisionSHA256: hash([]byte("decision")), PublisherSHA256: hash([]byte("publisher")), SourceManifestSHA256: hash([]byte("manifest")), ControlPlaneSHA256: hash([]byte("observer"))}
	if !req.Valid() {
		t.Fatal("valid request refused")
	}
	for _, caseName := range []string{"untrusted", "invalid", "cancelled"} {
		t.Run(caseName, func(t *testing.T) {
			f, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer w.Close()
			defer f.Close()
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			in := req
			if caseName == "cancelled" {
				cancel()
			}
			if caseName == "invalid" {
				in.DecisionSHA256 = req.OperatorIntentSHA256
			}
			if raw, err := RecoverReboot(ctx, in, f); raw != nil || !errors.Is(err, ErrRecoveryRequired) {
				t.Fatal("accepted pipe", err)
			}
			if _, err := f.Stat(); !errors.Is(err, os.ErrClosed) {
				t.Fatal("retained observer descriptor")
			}
		})
	}
}
