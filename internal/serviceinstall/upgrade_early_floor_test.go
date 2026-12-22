package serviceinstall

import (
	"crypto/ed25519"
	"errors"
	"maps"
	"testing"
)

// Before quiescence the diagnostic can still direct an operator to inspect
// staging or admission. A settled rollback must independently satisfy the
// local data floor, even when the target helper never ran.
func TestUpgradeEarlyRollbackLocalDataFloor(t *testing.T) {
	f, catalog := archivedUpgradeFixture(t)
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for i, stage := range upgradeReplayFixture().Attempts[0].Stages {
		t.Run(stage, func(t *testing.T) {
			attempt := upgradeReplayFixture().Attempts[0]
			attempt.Stages = attempt.Stages[:i+1]
			records := upgradeRecords(t, f, attempt)
			prefix := maps.Clone(records)
			delete(prefix, "receipt.json")
			snapshot := upgradeSnapshot{1, f.a.NodeID, hash(installIntentBytes(f.e.Installed)), f.b.FromReceiptSHA256, hash([]byte(records["receipt.json"]))}
			envelope := string(signUpgradeSnapshot(t, key, snapshot))
			scan := func(_ upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
				a, err := verify(records)
				if err != nil {
					return nil, err
				}
				return upgradeConsumption{a.Intent.AuthorizationSHA256: a.AuthorizationID}, nil
			}
			for _, tc := range []struct {
				floor string
				allow bool
			}{
				{"v1.3.0+local", true},
				{"v1.4.0", false},
			} {
				t.Run(tc.floor, func(t *testing.T) {
					prior, tail := interruptedUpgradeFixture(t, f, len(attempt.Stages))
					if !maps.Equal(tail.Records, prefix) || tail.Proof.Compat.Record.HelperStartWritesState {
						t.Fatal("expected identical pre-quiescence records and a non-writing helper")
					}
					tail.Proof.DataFloor = tc.floor
					want := upgradeInspectAdmission
					if stage == "intent" {
						want = upgradeInspectStaging
					}
					if got, err := classifyUpgradeInterruption(prior, tail); err != nil || got != want {
						t.Fatalf("interrupted prefix: got %v, %v, want %v", got, err, want)
					}

					// Challenge the same signed receipt with each local floor.
					reply := upgradeCurrentReply{Envelope: envelope, Proofs: []string{string(upgradeJSON(t, tail.Proof))}}
					source := fixtureUpgradeSource(pub, key, f.a.NodeID, &reply)
					source.Initial, source.Releases = f.initial, catalog
					used, err := source.verifyScan(t.Context(), scan)
					if tc.allow {
						if err != nil || len(used) != 1 || used[f.b.AuthorizationSHA256] != f.a.ID {
							t.Fatalf("equal-precedence rollback refused: %v, %v", used, err)
						}
					} else if used != nil || !errors.Is(err, ErrRecoveryRequired) {
						t.Fatalf("rollback below local data floor: %v, %v", used, err)
					}
				})
			}
		})
	}
}
