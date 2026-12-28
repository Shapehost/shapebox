package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Exercise the boundary immediately before the installed attempt. The
// independently provisioned owner refuses, and no launcher packet exists.
func TestInstalledChildAdmission(t *testing.T) {
	reviewed, plan, observation, forward := launchScopeFixture(t, true)
	scope, err := installedLaunchScope(reviewed, plan, observation, forward)
	journalOK(t, err)
	var proposal upgradeJournalPlan
	journalOK(t, decode([]byte(plan), &proposal))
	row := upgradeJSON(t, proposal.Authorization)
	if hash(row) != proposal.Binding.AuthorizationSHA256 {
		t.Fatal("fixture history differs from the signed authorization")
	}
	key := func(v byte) ed25519.PublicKey { return bytes.Repeat([]byte{v}, ed25519.PublicKeySize) }
	manifest := proposal.Binding.ManifestSHA256
	_, listener := witnessExchangeFixture(t)
	confirm, _ := witnessExchangeFixture(t)
	custody, _ := witnessExchangeFixture(t)
	channels := witnessChannels{
		listener: listener, confirmation: confirm, custody: custody, enrolled: [32]byte{1},
		operatorCustody: [2][32]byte{{2}, {3}}, confirmationCustody: [2][32]byte{{4}, {5}},
		invocationObserver: [2][32]byte{{6}, {7}}, node: scope.node, plan: reviewed,
	}
	for _, name := range []string{"refused", "shared_peer", "unrelated_enrollment", "history_drift", "channel_drift", "short_parent", "missing_pin", "replay"} {
		t.Run(name, func(t *testing.T) {
			parent := scope.until.Add(time.Minute)
			if name == "short_parent" {
				parent = forward.Add(-time.Second)
			}
			ctx, cancel := context.WithDeadline(t.Context(), parent)
			defer cancel()
			in := installedObservationInput{enrolled: channels.enrolled,
				witness: upgradeIssuerWitness{Key: key(1), Fetch: func(context.Context, string, string, [32]byte) (upgradeIssuerHead, []byte, error) {
					t.Fatal("issuer fetch before admission")
					return upgradeIssuerHead{}, nil, ErrRecoveryRequired
				}},
				catalog: upgradeCurrentSource{
					NodeID: scope.node, Witness: key(2),
					Releases: map[string]upgradeReleaseArchive{manifest: {Key: key(3)}},
					Fetch: func(context.Context, string, [32]byte) (upgradeCurrentReply, error) {
						t.Fatal("catalog fetch before admission")
						return upgradeCurrentReply{}, ErrRecoveryRequired
					},
				},
				rows: []string{string(row)}, prior: upgradeIssuerHead{Count: 1, SHA256: hash(row)},
				protected: func(context.Context) error { t.Fatal("observer before admission"); return ErrRecoveryRequired },
			}
			observer := &installerObservation{
				channels: channels, input: in.cloneTrust(),
				protect: func(context.Context, bool) error { t.Fatal("stage before admission"); return ErrRecoveryRequired },
			}
			var pins [5]*os.File
			for i := range pins {
				pin, err := os.Open(t.TempDir())
				journalOK(t, err)
				defer pin.Close()
				pins[i] = pin
			}
			checks := 0
			c := &installedChild{
				scope: scope, path: scope.dataDir, source: in.catalog, witness: in.witness, prior: in.prior, rows: in.rows,
				next:     upgradeProposal{Plan: plan, Observation: observation, Review: "{}"},
				approval: upgradeProjectionApproval{DocumentSHA256: hash([]byte("{}"))},
				attempt: installedUpgradeAttempt{
					opt: pins[0], units: pins[1], config: pins[2], freezeDir: pins[3], source: pins[4], observation: observer,
					exclusive: func(step context.Context) error {
						checks++
						end, ok := step.Deadline()
						if !ok || !end.Equal(scope.forward) || step.Err() != nil || step.Value(upgradeThawOnly{}) != nil {
							t.Fatal("wrong owner check window")
						}
						return ErrRecoveryRequired
					},
				},
			}
			want := 0
			switch name {
			case "refused", "replay":
				want = 1
			case "history_drift":
				observer.input.rows[0] += " "
			case "shared_peer":
				observer.channels.confirmation.Peer = observer.channels.custody.Peer
			case "unrelated_enrollment":
				observer.input.enrolled = [32]byte{8}
			case "channel_drift":
				observer.channels.plan = hash(nil)
			case "missing_pin":
				c.attempt.freezeDir = nil
			}
			run := func() {
				t.Helper()
				image, err := os.Open("/proc/self/exe")
				journalOK(t, err)
				defer image.Close()
				control, stage, err := newStageSocketPair()
				journalOK(t, err)
				defer control.Close()
				defer stage.Close()
				got, err := c.run(ctx, scope.ticket(), image, control, stage)
				if err != ErrRecoveryRequired || got != (upgradegrant.Terminal{}) || checks != want || !c.used.Load() || ctx.Err() != nil {
					t.Fatal("unexpected admission outcome", err, checks)
				}
				for _, file := range []*os.File{image, control, stage} {
					if _, err := file.Stat(); !errors.Is(err, os.ErrClosed) {
						t.Fatal("retained inherited descriptor")
					}
				}
			}
			run()
			if name == "replay" {
				run()
			}
			for _, pin := range pins {
				if _, err := pin.Stat(); err != nil {
					t.Fatal("consumed caller pin", err)
				}
			}
		})
	}
}
