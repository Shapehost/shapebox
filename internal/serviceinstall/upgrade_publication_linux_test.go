package serviceinstall

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Run from the staged test executable in the isolated Linux unit job.
// Each side connects with its own credentials, unlike a socket pair made
// by root before dropping privileges.
func TestUpgradePublicationPeer(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_NODE_PROBE") != "1" {
		t.Skip("requires staged node probe")
	}
	exe, err := os.Executable()
	journalOK(t, err)
	address := &net.UnixAddr{Name: filepath.Join(filepath.Dir(exe), "publication.sock"), Net: "unixpacket"}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	ack := upgradegrant.HeartbeatAck{Version: 1, Node: strings.Repeat("a", 32), Invocation: strings.Repeat("b", 32), Generation: hash([]byte("generation")), Sequence: 3, Pending: upgradegrant.Pending{Plan: hash([]byte("plan")), Authorization: hash([]byte("authorization"))}}
	want := upgradegrant.Publication{Ack: ack, Device: 7, Inode: 21, ChangedSec: 123, Size: int64(len(upgradeJSON(t, ack)))}
	if os.Geteuid() == int(UID) {
		conn, err := net.DialUnix("unixpacket", nil, address)
		journalOK(t, err)
		defer conn.Close()
		if !upgradegrant.PublicationReceiver(conn) {
			t.Fatal("installer identity")
		}
		journalOK(t, want.Send(ctx, conn))
		return
	}
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Fatal("requires root installer")
	}
	listener, err := net.ListenUnix("unixpacket", address)
	journalOK(t, err)
	defer listener.Close()
	journalOK(t, os.Chown(address.Name, 0, int(GID)))
	journalOK(t, os.Chmod(address.Name, 0620))
	deadline, _ := ctx.Deadline()
	journalOK(t, listener.SetDeadline(deadline))
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestUpgradePublicationPeer$")
	cmd.Dir = "/"
	cmd.Env = []string{"SHAPEBOX_TEST_NODE_PROBE=1"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: UID, Gid: GID}}
	cmd.Stderr = os.Stderr
	journalOK(t, cmd.Start())
	defer func() {
		if t.Failed() {
			cancel()
		}
		journalOK(t, cmd.Wait())
	}()
	conn, err := listener.AcceptUnix()
	journalOK(t, err)
	defer conn.Close()
	got, pid, err := upgradegrant.ReceivePublication(ctx, conn)
	journalOK(t, err)
	if got != want || pid != cmd.Process.Pid {
		t.Fatal("wrong publication or sender")
	}
}
