package serviceinstall

import (
	"crypto/sha256"
	"net"
	"os"
	"testing"
)

func TestInstallerOperatorMode(t *testing.T) {
	client, server := custodyTLSFixture(t)
	socket, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	listener := UpgradeListener{
		Listener: socket, Identity: server.Certificates[0], Roots: server.ClientCAs,
		Peer: sha256.Sum256(client.Certificates[0].Certificate[0]),
	}
	legacy := &installedOperator{listener: listener}
	used := &installedOperator{listener: listener}
	used.used.Store(true)
	prebound := &installedOperator{listener: listener, localStages: &stageObserver{}}

	// Mode selection precedes descriptor validation and observation binding.
	stage, observation := new(os.File), new(installerObservation)
	for _, tc := range []struct {
		name    string
		attempt installedUpgradeAttempt
		want    bool
	}{
		{"legacy", installedUpgradeAttempt{operator: legacy}, true},
		{"modern", installedUpgradeAttempt{stageSocket: stage, observation: observation, admissionTrust: hash(nil)}, true},
		{"missing_trust", installedUpgradeAttempt{stageSocket: stage, observation: observation}, false},
		{"bad_trust", installedUpgradeAttempt{stageSocket: stage, observation: observation, admissionTrust: "bad"}, false},
		{"legacy_trust", installedUpgradeAttempt{operator: legacy, admissionTrust: hash(nil)}, false},
		{"empty", installedUpgradeAttempt{}, false},
		{"missing_observation", installedUpgradeAttempt{stageSocket: stage, admissionTrust: hash(nil)}, false},
		{"missing_socket", installedUpgradeAttempt{observation: observation, admissionTrust: hash(nil)}, false},
		{"legacy_observation", installedUpgradeAttempt{operator: legacy, observation: observation}, false},
		{"legacy_socket", installedUpgradeAttempt{operator: legacy, stageSocket: stage}, false},
		{"modern_operator", installedUpgradeAttempt{stageSocket: stage, observation: observation, operator: legacy, admissionTrust: hash(nil)}, false},
		{"legacy_stages", installedUpgradeAttempt{operator: prebound}, false},
		{"legacy_consumed", installedUpgradeAttempt{operator: used}, false},
		{"legacy_unavailable", installedUpgradeAttempt{operator: &installedOperator{}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.attempt.validOperatorMode() != tc.want || legacy.used.Load() {
				t.Fatal("incorrect operator mode or premature consumption")
			}
		})
	}
}
