//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"strings"
	"testing"
)

func TestINS01RelayStatus(t *testing.T) {
	const original = "Name:\tins01vm.test\nPPid:\t42\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nGroups:\t \n"
	if !ins01RelayStatus(original, 42) || ins01RelayStatus(original, 41) {
		t.Fatal("parent PID")
	}
	for _, field := range []string{"Uid:", "Gid:", "Groups:", "PPid:"} {
		if ins01RelayStatus(strings.Replace(original, field, "omitted:", 1), 42) ||
			ins01RelayStatus(strings.Replace(original, field, field+" 10 ", 1), 42) {
			t.Fatalf("unbound credentials %s", field)
		}
	}
}

func TestINS01RelayPin(t *testing.T) {
	ctx, a, _ := ins01TestRelays(t)
	var pin ins01RelayPin
	if _, err := pin.connect(ctx); err == nil {
		t.Fatal("connected without pin")
	}
	if _, err := pin.accept(ctx, a.socket); err == nil {
		t.Fatal("accepted without pin")
	}
	if _, _, err := pin.authorize(ctx, a.socket, true); err == nil {
		t.Fatal("allowed detached fixture")
	}
	fd := int(a.socket.Fd())
	if ins01RelayNamed(fd, false) || ins01RelayNamed(fd, true) {
		t.Fatal("unnamed socket")
	}
	if _, _, err := listenINS01Relay(ctx, ins01SettlementDir(t)); err == nil {
		t.Fatal("arbitrary directory")
	}
}
