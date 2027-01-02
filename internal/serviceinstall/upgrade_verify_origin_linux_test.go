package serviceinstall

import (
	"errors"
	"math"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestVerifyRebootOrigin(t *testing.T) {
	f := newUpgradeFixture(t)
	p := &f.e.Installed
	p.Config.ResourceEnvelope = false
	p.Config.Installer.EnableService = false
	*p = sealFixture(*p)
	f.e.Generation.ResourceEnvelope = nil
	f.e.Generation.WorkspaceDevice, f.e.Generation.WorkspaceFilesystemUUID = 7, hiUUIDA
	f.e.Host = p.Snapshot
	plan, err := PlanFileBytes(*p)
	if err != nil {
		t.Fatal(err)
	}
	proof := upgradeHistoricalProof{f.e, f.now}
	c := rebootCheckpoint{Version: 1, Stop: rebootSwapStop{Plan: hash([]byte("plan")), Authorization: hash([]byte("grant")), Generation: proof.Generation.SHA256(),
		LastStage: hash([]byte("last")), Stage: "swapped", Count: 7, Signal: 9}, Historical: string(upgradeJSON(t, proof)), Trust: hash([]byte("trust")),
		Certificate: [32]byte{1}, IdentitySHA256: hash([]byte("identity")), InitialPlan: string(plan), Preflight: string(upgradeJSON(t, p.Config.Installer)),
		PreviousHelper: strings.Repeat("3", 32), PreviousNode: strings.Repeat("4", 32),
		Baseline: rebootBaseline{Sequence: 6, Epoch: 1, HeartbeatAt: f.now, CapturedAt: f.now.Add(8 * time.Second), CapabilitiesSHA256: hash([]byte("caps")), BindingSHA256: hash([]byte("binding"))}}
	for i := range c.Times {
		c.Times[i] = f.now.Add(time.Duration(i) * time.Second)
	}
	forward := f.now.Add(time.Minute)
	scope := upgradeLaunchScope{reviewed: c.Stop.Plan, observation: hash(upgradeJSON(t, f.e)), boot: hiBootA, installation: p.Digest, node: f.e.NodeID,
		generation: c.Stop.Generation, dataDir: p.Snapshot.DataDir, data: p.Snapshot.DataIdentity(), forward: forward, until: forward.Add(upgradeCleanupGrace)}
	copy(scope.units[:], installationUnits(*p))
	c.OwnerStamp = upgradeJournalStamp{Dev: 1, Ino: 3}
	c.Owner = string(scope.ownerRecord(c.Trust, upgradeJournalStamp{Dev: 1, Ino: 1}, upgradeJournalStamp{Dev: 1, Ino: 2}, c.OwnerStamp))
	c.Intent = reservedUpgradeIntent{1, f.e.NodeID, c.Stop.Plan, hash(scope.admissionTicket(c.Trust)), scope.observation, hash([]byte(c.Historical)), f.now}
	want := RebootVerification{ReceiptSHA256: hash([]byte("receipt")), QualificationSHA256: hash([]byte("health")), OperatorIntentSHA256: hash([]byte("intent"))}
	for _, fault := range []string{"exact", "missing", "size", "trailing", "pin", "owner", "intent", "empty", "history", "original", "config", "time", "expired", "boot", "capabilities", "binding", "epoch", "sequence", "old", "last", "signal", "invocation"} {
		t.Run(fault, func(t *testing.T) {
			candidate, pins, boot, at := c, want, hiBootB, f.now.Add(20*time.Second)
			switch fault {
			case "owner":
				candidate.Owner += " "
			case "intent":
				candidate.Intent.Node = ""
			case "empty":
				candidate.Baseline.HeartbeatAt = time.Time{}
			case "history":
				candidate.Historical += " "
			case "original":
				candidate.InitialPlan += " "
			case "config":
				candidate.Preflight += " "
			case "time":
				candidate.Times[6] = candidate.Baseline.CapturedAt.Add(time.Nanosecond)
			case "expired":
				at = proof.CertificateExpires
			case "boot":
				boot = hiBootA
			case "capabilities":
				candidate.Baseline.CapabilitiesSHA256 = strings.Repeat("0", 64)
			case "binding":
				candidate.Baseline.BindingSHA256 = ""
			case "epoch":
				candidate.Baseline.Epoch = math.MaxInt64
			case "sequence":
				candidate.Baseline.Sequence = 0
			case "old":
				candidate.Baseline.HeartbeatAt = f.now.Add(-2 * time.Minute)
			case "last":
				candidate.Baseline.CapturedAt = f.now.Add(time.Minute)
			case "signal":
				candidate.Stop.Signal = 0
			case "invocation":
				candidate.PreviousNode = candidate.PreviousHelper
			}
			raw := upgradeJSON(t, candidate)
			switch fault {
			case "missing":
				raw = nil
			case "size":
				raw = make([]byte, rebootLimit+1)
			case "trailing":
				raw = append(raw, ' ')
			}
			pins.CheckpointSHA256 = hash(raw)
			if fault == "pin" {
				pins.CheckpointSHA256 = hash([]byte("wrong checkpoint"))
			}
			got, err := decodeRebootOrigin(raw, pins, boot, at)
			if fault == "exact" {
				if err != nil || got == nil || !got.decision.valid() || got.proof.NodeID != proof.NodeID || got.owner.Plan != c.Stop.Plan {
					t.Fatal("valid pinned checkpoint refused", err)
				}
			} else if got != nil || !errors.Is(err, ErrRecoveryRequired) {
				t.Fatal("partial or accepted result")
			}
		})
	}
}

func TestVerifyRebootArchivePath(t *testing.T) {
	var v rebootReadback
	for _, pair := range [][2]string{
		{"relative", "launch-reboot"}, {"/a/../b", "launch-owner"},
		{"/a", ".."}, {"/a", "child/launch-intent"}, {"/a", "/"},
		{strings.Repeat("/a", 2047), "launch-reboot"},
	} {
		if dir, err := v.archive(pair[0], pair[1]); dir != nil || !errors.Is(err, ErrRecoveryRequired) || len(v.close) != 0 {
			t.Fatal("accepted invalid recovery path")
		}
	}
}

func TestVerifyRebootRelease(t *testing.T) {
	var order []int
	var r rebootReadback
	for i := range 4 {
		r.close = append(r.close, func() error {
			order = append(order, i)
			if i == 2 {
				return ErrRecoveryRequired
			}
			return nil
		})
	}
	if !errors.Is(r.release(), ErrRecoveryRequired) || r.release() != nil || !slices.Equal(order, []int{3, 2, 1, 0}) {
		t.Fatal("did not release every pin exactly once")
	}
}
