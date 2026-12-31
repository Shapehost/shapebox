//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
)

func TestINS01SupervisionDeniesUntrustedInput(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	lost := make(chan struct{})
	refuse := func(context.Context) error { t.Fatal("unreviewed observer called owner"); return ErrRecoveryRequired }
	open := func(context.Context, string, string) (INS01OwnerLinks, error) {
		t.Fatal("provisioned roles")
		return INS01OwnerLinks{}, ErrRecoveryRequired
	}
	submit := func(context.Context, machines.UpgradeHeartbeatEvidence) error {
		t.Fatal("submitted evidence")
		return ErrRecoveryRequired
	}
	in := INS01LaunchInput{Pair: ins01LaunchPair, Protected: refuse, Open: open, Submit: submit, Lost: lost, ObserveQualification: func(context.Context, machines.UpgradeHeartbeatEvidence, func(context.Context) error) error {
		t.Fatal("unreviewed observer checked qualification")
		return ErrRecoveryRequired
	}}
	for _, raw := range [][]byte{nil, []byte("{}"), []byte("{}\n"), make([]byte, 16385)} {
		in.Approval = raw
		if out, why := INS01Launch(ctx, in); out.Valid() || why != "launch-request" {
			t.Fatal("launch admitted")
		}
	}
	close(lost)
	if _, err := in.request(ctx); err == nil {
		t.Fatal("owner loss ignored")
	}
}

func TestINS01SupervisionRefusesStaleHolder(t *testing.T) {
	s := &ins01LaunchSession{}
	if s.observing(t.Context()) == nil || !s.failed.Load() {
		t.Fatal("uninitialized holder")
	}
	if s.observe(t.Context(), ins01LaunchRequest{}, nil) == nil {
		t.Fatal("unverified observer")
	}
}
