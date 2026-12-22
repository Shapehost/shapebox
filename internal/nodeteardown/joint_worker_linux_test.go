//go:build integration

package nodeteardown

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/teardownproof/jointtest"
	"golang.org/x/sys/unix"
)

type jointWorkerInput struct {
	Config    nodeclient.Config
	Pin       jointtest.ClientPin
	Heartbeat jointHeartbeatInput
}

type jointWorkerFrame struct {
	Kind string
	Body json.RawMessage
}

// Keep the DATA lock and SQL relay in the parent. Only the pinned directory
// and the worker's response pipe cross exec beyond standard descriptors.
func runJointWorker(t *testing.T, ctx context.Context, dir *os.File, cfg nodeclient.Config, pin jointtest.ClientPin, in jointHeartbeatInput, send, receive func(any)) jointtest.CommandRequest {
	t.Helper()
	requireRoot(t)
	if os.Getenv("SHAPEBOX_TEST_ISOLATED_TEARDOWN") != "1" || dir == nil || ctx.Err() != nil {
		t.Fatal("expected an isolated service worker")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	out, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestJointServiceWorker$", "-test.timeout=40s")
	cmd.Dir = "/"
	cmd.Env = []string{"SHAPEBOX_TEST_ISOLATED_TEARDOWN=1", "SHAPEBOX_TEST_JOINT_WORKER=1"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: serviceinstall.UID, Gid: serviceinstall.GID, Groups: []uint32{}}}
	cmd.ExtraFiles = []*os.File{dir, writer}
	var diagnostic bytes.Buffer
	cmd.Stdout, cmd.Stderr = &diagnostic, &diagnostic
	stdin, err := cmd.StdinPipe()
	if err != nil {
		writer.Close()
		t.Fatal(err)
	}
	defer stdin.Close()
	err = cmd.Start()
	writer.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			cancel()
			_ = cmd.Wait()
		}
	}()
	reply := json.NewEncoder(stdin)
	if err = reply.Encode(jointWorkerInput{cfg, pin, in}); err != nil {
		t.Fatal("sending service worker inputs", err)
	}
	frames := json.NewDecoder(io.LimitReader(out, 1<<20))
	frames.DisallowUnknownFields()
	var done jointtest.CommandRequest
	for {
		var frame jointWorkerFrame
		if err = frames.Decode(&frame); err != nil {
			stdin.Close()
			if err != io.EOF {
				cancel()
			}
			exit := cmd.Wait()
			t.Fatalf("incomplete service worker exchange: %v, exit %v: %s", err, exit, diagnostic.Bytes())
		}
		switch frame.Kind {
		case "send":
			if len(frame.Body) == 0 {
				t.Fatal("empty service worker request")
			}
			send(frame.Body)
		case "receive":
			if string(frame.Body) != "null" {
				t.Fatal("unexpected service worker response body")
			}
			var raw json.RawMessage
			receive(&raw)
			if len(raw) == 0 || reply.Encode(raw) != nil {
				t.Fatal("sending service worker response")
			}
		case "done":
			if json.Unmarshal(frame.Body, &done) != nil ||
				in.Challenge == "" && done != (jointtest.CommandRequest{}) ||
				in.Challenge != "" && (done.Action != "done" || done.Certificate != pin.Certificate) {
				t.Fatal("invalid service worker completion")
			}
			stdin.Close()
			if frames.Decode(&frame) != io.EOF {
				t.Fatal("unexpected trailing service worker frame")
			}
			if err = cmd.Wait(); err != nil || ctx.Err() != nil {
				t.Fatalf("service worker exit: %v, context %v: %s", err, ctx.Err(), diagnostic.Bytes())
			}
			return done
		default:
			t.Fatal("unexpected service worker request")
		}
	}
}

func TestJointServiceWorker(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_ISOLATED_TEARDOWN") != "1" || os.Getenv("SHAPEBOX_TEST_JOINT_WORKER") != "1" {
		t.Skip("requires isolated service-account client")
	}
	groups, err := os.Getgroups()
	if err != nil || len(groups) != 0 || os.Getuid() != int(serviceinstall.UID) || os.Geteuid() != int(serviceinstall.UID) ||
		os.Getgid() != int(serviceinstall.GID) || os.Getegid() != int(serviceinstall.GID) {
		t.Fatal("unexpected service worker credentials")
	}
	dir := os.NewFile(3, "service-parent")
	out := os.NewFile(4, "service-replies")
	if dir == nil || out == nil {
		t.Fatal("missing service worker descriptors")
	}
	defer dir.Close()
	defer out.Close()
	var parent, pipe unix.Stat_t
	if unix.Fstat(3, &parent) != nil || parent.Mode != unix.S_IFDIR|0711 || parent.Uid != 0 || parent.Gid != 0 ||
		unix.Fstat(4, &pipe) != nil || pipe.Mode&unix.S_IFMT != unix.S_IFIFO {
		t.Fatal("unexpected service worker descriptors")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()
	read := json.NewDecoder(io.LimitReader(os.Stdin, 4<<20))
	var input jointWorkerInput
	if read.Decode(&input) != nil || input.Config.StateDirectory != "/proc/self/fd/3/service-agent" {
		t.Fatal("invalid service worker input")
	}
	write := json.NewEncoder(out)
	frame := func(kind string, value any) {
		t.Helper()
		if ctx.Err() != nil || write.Encode(jointWorkerFrame{kind, dvJSON(t, value)}) != nil {
			t.Fatal("writing service worker frame")
		}
	}
	send := func(v any) { frame("send", v) }
	receive := func(v any) {
		t.Helper()
		frame("receive", nil)
		if read.Decode(v) != nil {
			t.Fatal("missing service worker response")
		}
	}
	cfg, pin, in := input.Config, input.Pin, input.Heartbeat
	calls := startJointCommandServer(t, cfg, pin)
	runJointHeartbeat(t, ctx, cfg, pin, calls, send, receive, in)
	var done jointtest.CommandRequest
	if in.Challenge != "" {
		done = runJointCommands(t, ctx, cfg, pin, calls, send, receive)
	}
	frame("done", done)
}
