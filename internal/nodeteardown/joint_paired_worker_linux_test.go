//go:build integration

package nodeteardown

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/teardownproof"
	"github.com/shapehost/shapebox/internal/teardownproof/jointtest"
	"golang.org/x/sys/unix"
)

type pairedWorkerInput struct {
	Config   nodeclient.Config
	Deadline time.Time
	Raw      []byte
}

// The test goroutine retains DATA, the server and the SQL relay. Start
// one client, answer its request, then call finish on that same goroutine.
func startPairedWorker(t *testing.T, ctx context.Context, cfg nodeclient.Config, state, ca *os.File, raw []byte) (func() []byte, <-chan struct{}, func()) {
	t.Helper()
	requireRoot(t)
	if os.Getenv("SHAPEBOX_TEST_ISOLATED_TEARDOWN") != "1" || ctx == nil || ctx.Err() != nil ||
		state == nil || ca == nil || len(raw) == 0 || len(raw) > teardownproof.MaxPairedChallengeBytes {
		t.Fatal("invalid isolated paired worker request")
	}
	step, cancel := context.WithTimeout(ctx, 20*time.Second)
	t.Cleanup(cancel)
	deadline, _ := step.Deadline()
	cfg.StateDirectory = "/proc/self/fd/3/."
	cfg.ServerCAFile = "/proc/self/fd/4/server-ca.pem"
	cfg.NodeCAFile = "/proc/self/fd/4/node-ca.pem"
	cfg.TicketFile = "/proc/self/fd/4/absent"
	input, err := json.Marshal(pairedWorkerInput{cfg, deadline, raw})
	if err != nil || len(input) > 64<<10 {
		t.Fatal("invalid paired worker input")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	out, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := out.SetReadDeadline(deadline); err != nil {
		out.Close()
		writer.Close()
		cancel()
		t.Fatal(err)
	}
	cmd := exec.CommandContext(step, exe, "-test.run=^TestJointPairedWorker$", "-test.timeout=22s")
	cmd.Dir = "/"
	cmd.Env = []string{"SHAPEBOX_TEST_ISOLATED_TEARDOWN=1", "SHAPEBOX_TEST_PAIRED_WORKER=1"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: serviceinstall.UID, Gid: serviceinstall.GID, Groups: []uint32{}}}
	cmd.ExtraFiles = []*os.File{state, ca, writer}
	cmd.Stdin = bytes.NewReader(input)
	cmd.WaitDelay = time.Second
	err = cmd.Start()
	writer.Close()
	if err != nil {
		out.Close()
		cancel()
		t.Fatal(err)
	}
	exited := make(chan struct{})
	var exitErr error
	go func() {
		exitErr = cmd.Wait()
		close(exited)
	}()
	stop := func() {
		cancel()
		<-exited
		out.Close()
	}
	finish := func() []byte {
		t.Helper()
		<-exited
		// The only allowed payload fits in an empty pipe. Wait for the
		// service lock to be released and reject any trailing output.
		if err := exitErr; err != nil || step.Err() != nil {
			t.Fatalf("paired worker exit: %v, context %v", err, step.Err())
		}
		signature, err := io.ReadAll(io.LimitReader(out, ed25519.SignatureSize+1))
		if err != nil || len(signature) != ed25519.SignatureSize || !time.Now().Before(deadline) {
			t.Fatal("invalid paired worker response")
		}
		return signature
	}
	return finish, exited, stop
}

func TestJointPairedWorker(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_ISOLATED_TEARDOWN") != "1" || os.Getenv("SHAPEBOX_TEST_PAIRED_WORKER") != "1" {
		t.Skip("requires isolated paired client")
	}
	groups, err := os.Getgroups()
	if err != nil || len(groups) != 0 || os.Getuid() != int(serviceinstall.UID) || os.Geteuid() != int(serviceinstall.UID) ||
		os.Getgid() != int(serviceinstall.GID) || os.Getegid() != int(serviceinstall.GID) {
		t.Fatal("unexpected paired worker credentials")
	}
	state, ca, out := os.NewFile(3, "service-agent"), os.NewFile(4, "trust"), os.NewFile(5, "signature")
	if state == nil || ca == nil || out == nil {
		t.Fatal("missing paired worker descriptors")
	}
	defer state.Close()
	defer ca.Close()
	defer out.Close()
	var dir, roots, pipe unix.Stat_t
	if unix.Fstat(3, &dir) != nil || dir.Mode != unix.S_IFDIR|0700 || dir.Uid != serviceinstall.UID || dir.Gid != serviceinstall.GID ||
		unix.Fstat(4, &roots) != nil || roots.Mode != unix.S_IFDIR|0711 || roots.Uid != 0 || roots.Gid != 0 ||
		unix.Fstat(5, &pipe) != nil || pipe.Mode&unix.S_IFMT != unix.S_IFIFO {
		t.Fatal("unexpected paired worker descriptors")
	}
	data, err := io.ReadAll(io.LimitReader(os.Stdin, (64<<10)+1))
	var input pairedWorkerInput
	if err != nil || len(data) > 64<<10 || json.Unmarshal(data, &input) != nil ||
		len(input.Raw) == 0 || len(input.Raw) > teardownproof.MaxPairedChallengeBytes || !time.Now().Before(input.Deadline) {
		t.Fatal("invalid paired worker frame")
	}
	cfg := input.Config
	address, err := netip.ParseAddrPort(strings.TrimPrefix(cfg.ServerURL, "https://"))
	if err != nil || !address.Addr().IsLoopback() || address.Port() == 0 || cfg.ServerURL != "https://"+address.String() ||
		cfg.ExpectedNodeID == "" || cfg.StateDirectory != "/proc/self/fd/3/." || cfg.TicketFile != "/proc/self/fd/4/absent" ||
		cfg.ServerCAFile != "/proc/self/fd/4/server-ca.pem" || cfg.NodeCAFile != "/proc/self/fd/4/node-ca.pem" {
		t.Fatal("unexpected paired worker configuration")
	}
	ctx, cancel := context.WithDeadline(t.Context(), input.Deadline)
	defer cancel()
	// Pin the pre-existing lock across the non-creating historical open.
	// An absent or replaced name must never be repaired by this worker.
	fd, err := unix.Openat(3, "lock", unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal("missing installed service lock")
	}
	defer unix.Close(fd)
	var lock unix.Stat_t
	if unix.Fstat(fd, &lock) != nil || lock.Mode != unix.S_IFREG|0600 || lock.Nlink != 1 ||
		lock.Uid != serviceinstall.UID || lock.Gid != serviceinstall.GID {
		t.Fatal("invalid installed service lock")
	}
	intact := func() bool {
		var current unix.Stat_t
		return unix.Fstatat(3, "lock", &current, unix.AT_SYMLINK_NOFOLLOW) == nil &&
			current.Dev == lock.Dev && current.Ino == lock.Ino && current.Mode == lock.Mode &&
			current.Uid == lock.Uid && current.Gid == lock.Gid && current.Nlink == 1
	}
	client, err := nodeclient.OpenPairedFixture(cfg, state)
	if err != nil {
		t.Fatal("opening installed paired identity", err)
	}
	defer client.Close()
	if !intact() {
		t.Fatal("installed service lock changed during open")
	}
	signature, err := client.PairedChallenge(ctx, input.Raw)
	if err != nil || len(signature) != ed25519.SignatureSize || ctx.Err() != nil || !intact() {
		t.Fatal("paired worker exchange failed", err)
	}
	if n, err := out.Write(signature); err != nil || n != ed25519.SignatureSize {
		t.Fatal("writing paired worker signature")
	}
}

// A fresh worker acquires the service lock for exactly one request.
// Only the test goroutine interacts with the separate SQL supervisor.
func (r *jointFreshReview) pairedTLS(t *testing.T, ctx context.Context, installed *jointStatePair, local teardownproof.PairedChallenge, raw []byte) []byte {
	t.Helper()
	r.locked()
	installed.verify(t)
	cfg, err := nodeclient.LoadConfig(serviceinstall.TeardownConfigRoot + "/node.json")
	if err != nil {
		t.Fatal(err)
	}
	cfg.ServerCAFile = serviceinstall.TeardownConfigRoot + "/server-ca.pem"
	cfg.NodeCAFile = serviceinstall.TeardownConfigRoot + "/node-ca.pem"
	ca, err := os.Open(filepath.Dir(jointServiceState(t, r.before.Host.DataDir)))
	if err != nil {
		t.Fatal(err)
	}
	defer ca.Close()
	fd, err := unix.FcntlInt(uintptr(installed.dir.fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	state := os.NewFile(uintptr(fd), "installed-state")
	defer state.Close()
	if r.transport.Direct {
		return r.forwardPairedTLS(t, ctx, installed, cfg, state, ca, local, raw)
	}
	pin := jointtest.ClientPin{NodeID: r.client.NodeID, Certificate: r.client.Certificate, CSR: r.client.CSR}
	calls := make(chan []byte)
	reply := make(chan []byte, 1)
	step, cancel := context.WithTimeout(ctx, 20*time.Second)
	handler := machines.PairedRelayFixture(step, local, pin.Certificate, [32]byte(r.refresh.key), func(call context.Context, request []byte) ([]byte, error) {
		select {
		case calls <- request:
		case <-call.Done():
			return nil, call.Err()
		}
		select {
		case sig := <-reply:
			return sig, nil
		case <-call.Done():
			return nil, call.Err()
		}
	})
	server := startJointListener(t, cfg, pin, handler, nil)
	defer server.Close()
	defer cancel()
	finish, exited, stop := startPairedWorker(t, step, cfg, state, ca, raw)
	defer stop()
	select {
	case request := <-calls:
		if !bytes.Equal(request, raw) {
			t.Fatal("paired request changed across TLS")
		}
		r.locked()
		installed.verify(t)
		r.send(request)
	case <-exited:
		t.Fatal("paired worker exited before sending a verified challenge")
	case <-step.Done():
		t.Fatal("missing installed client TLS request", step.Err())
	}
	r.locked()
	var signature []byte
	outer, ok := ctx.Deadline()
	end, _ := step.Deadline()
	if !ok || r.replies == nil || r.replies.SetReadDeadline(end) != nil {
		t.Fatal("unbounded SQL relay")
	}
	r.receive(&signature)
	if r.replies.SetReadDeadline(outer) != nil || step.Err() != nil {
		t.Fatal("late SQL relay")
	}
	r.locked()
	installed.verify(t)
	reply <- signature
	got := finish()
	r.locked()
	installed.verify(t)
	if !bytes.Equal(got, signature) || step.Err() != nil {
		t.Fatal("paired response changed across TLS")
	}
	return got
}
