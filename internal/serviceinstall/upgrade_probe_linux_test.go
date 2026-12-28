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

func upgradeStackFixture() hostruntime.StoppedStackObservation {
	return hostruntime.StoppedStackObservation{Version: 1, Scope: "stopped_stack_observation", SHA256: strings.Repeat("a", 64)}
}

func TestUpgradeStoppedStackProbeOutput(t *testing.T) {
	want := upgradeStackFixture()
	raw := string(upgradeJSON(t, want))
	got, err := parseUpgradeStoppedStack(t.Context(), raw)
	if err != nil || got != want {
		t.Fatal("valid stopped stack refused", err)
	}
	if _, err := parseUpgradeGeneration(t.Context(), raw); err != ErrRecoveryRequired {
		t.Fatal("partial evidence admitted as a running generation")
	}
	for _, bad := range []string{
		"", raw + "\n", raw + "{}", strings.Repeat(" ", maxJSON) + raw,
		string(upgradeJSON(t, upgradeGenerationFixture(t))),
		strings.Replace(raw, want.SHA256, "invalid", 1),
		strings.Replace(raw, want.Scope, "generation_observation", 1),
		strings.Replace(raw, "{", `{"ready":true,`, 1),
	} {
		got, err := parseUpgradeStoppedStack(t.Context(), bad)
		if err != ErrRecoveryRequired || got != (hostruntime.StoppedStackObservation{}) {
			t.Fatal("invalid observation returned stopped stack evidence")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := parseUpgradeStoppedStack(ctx, raw); err != ErrRecoveryRequired || got != (hostruntime.StoppedStackObservation{}) {
		t.Fatal("canceled observation returned stopped stack evidence")
	}
	for _, bad := range []UpgradeProbeCommand{"", "release", UpgradeProbeStoppedStack + " "} {
		if bad.Valid() {
			t.Fatal("unknown child command accepted")
		}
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
	t.Run("generation", func(t *testing.T) {
		checkUpgradeNodeProbe(t, listener, cli, runUpgradeGenerationProbe, "/v1/linux-smoke/generation", upgradeGenerationFixture(t))
	})
	t.Run("candidate limits", func(t *testing.T) {
		c := hostruntime.CandidateLimits{Version: 1, Scope: hostruntime.CandidateLimitsScope, Stack: upgradeStackFixture(), ProfileSHA256: strings.Repeat("b", 64), Challenge: strings.Repeat("c", 64), MemoryMax: "805306368", CPUMax: "100000 100000", PidsMax: "64"}
		checkUpgradeNodeProbe(t, listener, cli, func(ctx context.Context, pid int, binary *os.File) (hostruntime.CandidateLimits, error) {
			return runCandidateLimitsProbe(ctx, pid, binary, c.Challenge)
		}, "/v1/linux-smoke/candidate-limits?challenge="+c.Challenge, c)
	})
	t.Run("stopped stack", func(t *testing.T) {
		checkUpgradeNodeProbe(t, listener, cli, runUpgradeStoppedStackProbe, "/v1/linux-smoke/stopped-stack", upgradeStackFixture())
	})
}

func checkUpgradeNodeProbe[T any](t *testing.T, listener *net.UnixListener, cli *os.File, probe func(context.Context, int, *os.File) (T, error), path string, want T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	pid := os.Getpid()
	var zero T
	if got, err := probe(ctx, pid+1, cli); err != ErrRecoveryRequired || ctx.Err() != nil ||
		!reflect.DeepEqual(got, zero) {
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
		g   T
		err error
	}
	done := make(chan result, 1)
	defer func() {
		cancel()
		<-done
	}()
	go func() {
		defer close(done)
		g, err := probe(ctx, pid, cli)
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
		t.Fatal("observation request did not use the node identity")
	}
	req, err := http.ReadRequest(bufio.NewReader(conn))
	journalOK(t, err)
	defer req.Body.Close()
	if req.Method != http.MethodGet || req.RequestURI != path || req.ContentLength != 0 {
		t.Fatal("unexpected helper request")
	}
	body := upgradeJSON(t, want)
	_, err = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
	journalOK(t, err)
	got := <-done
	if got.err != nil || !reflect.DeepEqual(got.g, want) {
		t.Fatal("unexpected CLI observation", got.err)
	}
}
