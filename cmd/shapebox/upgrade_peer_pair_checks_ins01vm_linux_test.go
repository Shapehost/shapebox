//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package main

import (
	"testing"

	"github.com/shapehost/shapebox/internal/serviceinstall"
)

// Independent expectations for both signed pairs. The service build tag
// determines which one the CLI must accept. Neither is read from the guest.
type ins01PeerPins struct {
	pair, cycle, manifest, helper, permit string
}

func ins01ExpectedPeerPins() (selected, other ins01PeerPins) {
	ordinary := ins01PeerPins{
		pair:     "099ca84127880aac59255fe06de4771c565e32c721a48314aef197e99f6e55d7",
		cycle:    "inspect-v1,40f7d005940b4f5af11bda1d2874cc4837237303,d7fc9616897ab15d486a918cf97613af65d29661fc5a65cfc688b80640ebfdad",
		manifest: "edc4468d91b6d100e1db96a90ddca95bede6a7f9e2d00f89b38cc9077e3c0092",
		helper:   "1b726f8e7cb01f400ca61eaedb0ec66f90d940317d3f4bbb1e58bfc38ecf0ce9",
		permit:   "shapebox/ins01-ordinary-launch-test/v1\x00",
	}
	rollback := ins01PeerPins{
		pair:     "6b18249c26608e0a581bc165d6572fa20679ca903d49209ff11abcd5d8c250e0",
		cycle:    "inspect-v1,77584f4906fc1dbfe9c9e1eeee1e6cd01f98adf7,1b726f8e7cb01f400ca61eaedb0ec66f90d940317d3f4bbb1e58bfc38ecf0ce9",
		manifest: "54e8a6b291a6614221562ca455760b2961aec9209cfa050340b76c67d5436768",
		helper:   "39e305f98593ad4cb4170cbf940f2a2db2ea4d25095d1b21b38a3c5aa0c1f583",
		permit:   "shapebox/ins01-rollback-launch-test/v1\x00",
	}
	if serviceinstall.INS01RollbackPair {
		return rollback, ordinary
	}
	return ordinary, rollback
}

func TestINS01PeerPairSelection(t *testing.T) {
	want, _ := ins01ExpectedPeerPins()
	got := ins01PeerPins{ins01EligibleReview, ins01SourceCycle, ins01TargetManifest, ins01TargetHelper, ins01PermitDomain}
	if !serviceinstall.INS01EligiblePair || got != want || ins01EligibleCLI != "7d88f9b4ec4e4e45640c7e56bba91fac81d205f49e3ad8ba2048b0fe6905e314" {
		t.Fatal("wrong peer fixture for installed release")
	}
}

func TestINS01PeerExclusiveAction(t *testing.T) {
	rollback := serviceinstall.INS01RollbackPair
	for name, want := range map[string]bool{"peer-login-v1": !rollback, "peer-coordinate-v1": !rollback && !ins01InterruptMode, "peer-interrupt-v1": ins01InterruptMode && ins01LaunchAction == "peer-interrupt-v1", "peer-crash-v1": ins01InterruptMode && ins01LaunchAction == "peer-crash-v1", "peer-reboot-v1": ins01InterruptMode && ins01LaunchAction == "peer-reboot-v1", "peer-rollback-v1": rollback, "": false, "peer-rollback": false} {
		if ins01AllowedAction(name) != want {
			t.Fatal("action crossed release pair")
		}
	}
	keys := ins01ReviewKeys()
	if !rollback && (len(keys) != 1 || keys[0] != (ins01ReviewKey{ins01Installer, "installer.key"})) {
		t.Fatal("forward operator received rollback roles")
	}
}
