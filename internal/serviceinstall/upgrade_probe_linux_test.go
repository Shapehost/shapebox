package serviceinstall

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"golang.org/x/sys/unix"
)

func upgradeGenerationFixture(t *testing.T) hostruntime.GenerationObservation {
	t.Helper()
	g := newUpgradeFixture(t).e.Generation
	return hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: g, SHA256: g.SHA256()}
}

func TestUpgradeGenerationProbeOutput(t *testing.T) {
	want := upgradeGenerationFixture(t)
	raw := string(upgradeJSON(t, want))
	got, err := parseUpgradeGeneration(t.Context(), raw)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("valid observation refused", err)
	}
	ready, incomplete, drift := want, want, want
	ready.Ready = true
	incomplete.Generation.Artifacts = nil
	incomplete.SHA256 = incomplete.Generation.SHA256()
	drift.Generation.Kernel += "-changed"
	for _, bad := range []string{
		"", raw + "\n", raw + "{}", strings.Repeat(" ", maxJSON) + raw,
		string(upgradeJSON(t, ready)), string(upgradeJSON(t, incomplete)), string(upgradeJSON(t, drift)),
	} {
		got, err := parseUpgradeGeneration(t.Context(), bad)
		if err != ErrRecoveryRequired || !reflect.DeepEqual(got, hostruntime.GenerationObservation{}) {
			t.Fatal("invalid observation returned evidence")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := parseUpgradeGeneration(ctx, raw); err != ErrRecoveryRequired || !reflect.DeepEqual(got, hostruntime.GenerationObservation{}) {
		t.Fatal("canceled observation returned evidence")
	}
}

// Run sequentially with TestHelperNodeProbe in the same disposable Linux
// environment. The fixture exclusively creates its private socket directory.
func TestUpgradeGenerationNodeProbe(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_NODE_PROBE") != "1" {
		t.Skip("requires private /run and staged CLI")
	}
	if os.Geteuid() != 0 || os.Getegid() != 0 || os.Getpid() <= 1 {
		t.Fatal("requires container root under an init or shell")
	}
	const dir = "/run/shapebox-helper"
	const socket = dir + "/helper.sock"
	journalOK(t, os.Mkdir(dir, 0700))
	defer func() { journalOK(t, os.Remove(dir)) }()
	journalOK(t, os.Chown(dir, 0, int(GID)))
	journalOK(t, os.Chmod(dir, 0750))
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	journalOK(t, err)
	defer listener.Close()
	journalOK(t, os.Chown(socket, 0, int(GID)))
	journalOK(t, os.Chmod(socket, 0660))
	cli, err := os.OpenFile("/tmp/shapebox", os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	journalOK(t, err)
	defer cli.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	pid := os.Getpid()
	if got, err := runUpgradeGenerationProbe(ctx, pid+1, cli); err != ErrRecoveryRequired || ctx.Err() != nil ||
		!reflect.DeepEqual(got, hostruntime.GenerationObservation{}) {
		t.Fatal("wrong listener PID did not promptly refuse")
	}
	// The refused connection must close before sending an HTTP request.
	journalOK(t, listener.SetDeadline(time.Now().Add(5*time.Second)))
	refused, err := listener.AcceptUnix()
	journalOK(t, err)
	defer refused.Close()
	journalOK(t, refused.SetReadDeadline(time.Now().Add(time.Second)))
	if n, err := refused.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatal("request sent to an unverified listener")
	}

	type result struct {
		g   hostruntime.GenerationObservation
		err error
	}
	done := make(chan result, 1)
	defer func() {
		cancel()
		<-done
	}()
	go func() {
		defer close(done)
		g, err := runUpgradeGenerationProbe(ctx, pid, cli)
		done <- result{g, err}
	}()
	conn, err := listener.AcceptUnix()
	journalOK(t, err)
	defer conn.Close()
	journalOK(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	raw, err := conn.SyscallConn()
	journalOK(t, err)
	var peer *unix.Ucred
	var peerErr error
	journalOK(t, raw.Control(func(fd uintptr) {
		peer, peerErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}))
	if peerErr != nil || peer == nil || peer.Uid != UID || peer.Gid != GID {
		t.Fatal("generation request did not use the node identity")
	}
	req, err := http.ReadRequest(bufio.NewReader(conn))
	journalOK(t, err)
	defer req.Body.Close()
	if req.Method != http.MethodGet || req.RequestURI != "/v1/linux-smoke/generation" || req.ContentLength != 0 {
		t.Fatal("unexpected helper request")
	}
	want := upgradeGenerationFixture(t)
	body := upgradeJSON(t, want)
	_, err = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
	journalOK(t, err)
	got := <-done
	if got.err != nil || !reflect.DeepEqual(got.g, want) {
		t.Fatal("unexpected CLI generation", got.err)
	}
}
