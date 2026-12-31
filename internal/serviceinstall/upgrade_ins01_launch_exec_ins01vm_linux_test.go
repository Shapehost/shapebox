//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"testing"
)

func TestINS01InstallerRefusesUnpinnedCaller(t *testing.T) {
	t.Setenv("SB_INS01_ACTION", "peer-login-v1")
	open := func(context.Context, INS01ChildChannels, string) (INS01InstallerLinks, error) {
		t.Fatal("untrusted process opened the installer")
		return INS01InstallerLinks{}, ErrRecoveryRequired
	}
	for _, args := range [][]string{nil, {""}, {"installed-upgrade-child"}, {"installed-upgrade-child", "extra"}, {"__upgrade-helper-generation"}} {
		if ins01InstallerGuest(args) || INS01RunInstaller(args, ins01KeyFixture(), open) != ErrRecoveryRequired {
			t.Fatal("untrusted process entered the installer")
		}
	}
	args := []string{installedUpgradeChildCommand}
	if INS01RunInstaller(args, INS01ChildKeys{}, open) != ErrRecoveryRequired || INS01RunInstaller(args, ins01KeyFixture(), nil) != ErrRecoveryRequired {
		t.Fatal("missing installer authority accepted")
	}
	for _, p := range []string{"", "/root", ins01LeaseSocketDir + "/", ins01OwnerPath + "/.", ins01FreezePath + "/../launch-health"} {
		if f, err := ins01PrivateDir(p); f != nil || err != ErrRecoveryRequired {
			t.Fatal("unexpected launch path accepted")
		}
	}
}
