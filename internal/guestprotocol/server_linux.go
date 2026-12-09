//go:build linux

package guestprotocol

import (
	"context"
	"errors"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/shapehost/shapebox/internal/guestfile"
	"github.com/shapehost/shapebox/internal/guestpty"
)

// ServeConn processes exactly one request and closes the connection. Caller must
// cap concurrent connections; the command binary allows eight active sessions.
func ServeConn(conn net.Conn) { ServeConnContext(context.Background(), conn) }
func ServeConnContext(ctx context.Context, conn net.Conn) {
	serveConnWithHandler(ctx, conn, HandleContext)
}
func serveConnWithHandler(ctx context.Context, conn net.Conn, handler func(context.Context, Request) Response, afterReply ...func(Request, Response)) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(35 * time.Second))
	var req Request
	if err := ReadFrame(conn, &req); err != nil {
		_ = WriteFrame(conn, Response{Version: Version, Error: "invalid_frame"})
		return
	}
	response := handler(ctx, req)
	if WriteFrame(conn, response) == nil && len(afterReply) > 0 && afterReply[0] != nil {
		afterReply[0](req, response)
	}
}
func Handle(req Request) Response { return HandleContext(context.Background(), req) }
func HandleContext(ctx context.Context, req Request) Response {
	return handleWithClock(ctx, req, setRealtime)
}
func handleWithClock(ctx context.Context, req Request, setter func(ClockRequest) error) Response {
	return handleWithDependencies(ctx, req, setter, HandleFile)
}

type ptyEndpoint interface {
	Epoch() string
	Handle(context.Context, guestpty.Request) guestpty.Result
}

func handleWithDependencies(ctx context.Context, req Request, setter func(ClockRequest) error, file func(context.Context, guestfile.Command) guestfile.Result) Response {
	return handleWithPTY(ctx, req, setter, file, nil)
}
func handleWithPTY(ctx context.Context, req Request, setter func(ClockRequest) error, file func(context.Context, guestfile.Command) guestfile.Result, pty ptyEndpoint) Response {
	out := Response{Version: Version, ID: req.ID}
	if req.Version != Version || len(req.ID) == 0 || len(req.ID) > 128 {
		out.Error = "invalid_request"
		out.ID = ""
		return out
	}
	if req.Shutdown != nil || req.Network != nil || req.AndroidAction != nil || req.Android != nil || req.NetworkObserve != nil || req.ExecJob != nil {
		out.Error = "invalid_request"
		return out
	}
	if (req.PTY != nil && req.Op != "pty") || (req.Discover != nil && req.Op != "pty_discover") {
		out.Error = "invalid_request"
		return out
	}
	switch req.Op {
	case "ready":
		if req.Exec != nil || req.Clock != nil || req.File != nil {
			out.Error = "invalid_request"
			return out
		}
		out.Capabilities = []string{"ready", "exec-v1", "clock-sync-v1", guestfile.Capability}
		if pty != nil {
			out.PTYAgentEpoch = pty.Epoch()
			if !validPTYEpoch(out.PTYAgentEpoch) {
				out.Error = "pty_unavailable"
				out.Capabilities = nil
				out.PTYAgentEpoch = ""
				return out
			}
			out.Capabilities = append(out.Capabilities, guestpty.Capability)
		}
	case "exec":
		if req.Clock != nil || req.File != nil {
			out.Error = "invalid_request"
			return out
		}
		if err := validateExec(req.Exec); err != nil {
			out.Error = "invalid_exec"
			return out
		}
		result, err := execute(ctx, *req.Exec)
		if err != nil {
			out.Error = "exec_start_failed"
			return out
		}
		out.Exec = &result
	case "clock_sync":
		if req.Exec != nil || req.File != nil {
			out.Error = "invalid_request"
			return out
		}
		if req.Clock == nil || req.Clock.UnixSeconds < 1577836800 || req.Clock.UnixSeconds >= 4102444800 || req.Clock.Nanoseconds < 0 || req.Clock.Nanoseconds >= 1000000000 {
			out.Error = "invalid_clock"
			return out
		}
		if ctx.Err() != nil {
			out.Error = "request_canceled"
			return out
		}
		if err := setter(*req.Clock); err != nil {
			out.Error = "clock_set_failed"
			return out
		}
		applied := *req.Clock
		out.Clock = &applied
	case "file":
		if req.Exec != nil || req.Clock != nil {
			out.Error = "invalid_request"
			return out
		}
		if req.File == nil || req.File.FileID != req.ID || req.File.Validate() != nil {
			out.Error = "invalid_file"
			return out
		}
		if ctx.Err() != nil {
			out.Error = "request_canceled"
			return out
		}
		result := file(ctx, *req.File)
		if result.ValidateFor(*req.File) != nil {
			out.Error = "invalid_file_result"
			return out
		}
		out.File = &result
	case "pty":
		if req.Exec != nil || req.Clock != nil || req.File != nil || req.Discover != nil {
			out.Error = "invalid_request"
			return out
		}
		if req.PTY == nil || req.PTY.Validate() != nil || req.ID != req.PTY.Identity.SessionID {
			out.Error = "invalid_pty"
			return out
		}
		if pty == nil {
			out.Error = "pty_unavailable"
			return out
		}
		if ctx.Err() != nil {
			out.Error = "request_canceled"
			return out
		}
		result := pty.Handle(ctx, *req.PTY)
		if result.ValidateFor(*req.PTY) != nil {
			out.Error = "invalid_pty_result"
			return out
		}
		out.PTY = &result
	case "pty_discover":
		if req.Exec != nil || req.Clock != nil || req.File != nil || req.PTY != nil {
			out.Error = "invalid_request"
			return out
		}
		if req.Discover == nil || req.Discover.Validate() != nil {
			out.Error = "invalid_pty_discovery"
			return out
		}
		if pty == nil {
			out.Error = "pty_unavailable"
			return out
		}
		if ctx.Err() != nil {
			out.Error = "request_canceled"
			return out
		}
		hash, _ := req.Discover.SHA256()
		result := guestpty.DiscoveryResult{Version: guestpty.Version, RequestSHA256: hash, AgentEpoch: pty.Epoch(), Capability: guestpty.Capability}
		if result.ValidateFor(*req.Discover) != nil {
			out.Error = "invalid_pty_discovery_result"
			return out
		}
		out.Discover = &result
	default:
		out.Error = "unsupported_operation"
	}
	return out
}
func validPTYEpoch(value string) bool {
	if len(value) != 32 {
		return false
	}
	for _, c := range value {
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
func validateExec(r *ExecRequest) error {
	if r == nil || r.UID == nil || r.GID == nil || len(r.Argv) == 0 || len(r.Argv) > 128 || !filepath.IsAbs(r.Argv[0]) || !filepath.IsAbs(r.Cwd) || r.TimeoutMS < 1 || r.TimeoutMS > 30000 || r.MaxOutputBytes < 1 || r.MaxOutputBytes > MaxOutput || len(r.Env) > 128 {
		return errors.New("invalid exec")
	}
	for _, a := range r.Argv {
		if strings.ContainsRune(a, 0) {
			return errors.New("nul argv")
		}
	}
	seen := map[string]bool{}
	for _, e := range r.Env {
		k, _, ok := strings.Cut(e, "=")
		if !ok || k == "" || strings.ContainsRune(e, 0) || seen[k] {
			return errors.New("invalid env")
		}
		seen[k] = true
	}
	if strings.ContainsRune(r.Cwd, 0) {
		return errors.New("nul cwd")
	}
	return nil
}

type output struct {
	mu             sync.Mutex
	remaining      int
	truncated      bool
	stdout, stderr []byte
}
type stream struct {
	o      *output
	stderr bool
}

func (w stream) Write(p []byte) (int, error) {
	w.o.mu.Lock()
	defer w.o.mu.Unlock()
	n := len(p)
	take := n
	if take > w.o.remaining {
		take = w.o.remaining
		w.o.truncated = true
	}
	if w.stderr {
		w.o.stderr = append(w.o.stderr, p[:take]...)
	} else {
		w.o.stdout = append(w.o.stdout, p[:take]...)
	}
	w.o.remaining -= take
	return n, nil
}
func execute(parent context.Context, r ExecRequest) (ExecResult, error) {
	ctx, cancel := context.WithTimeout(parent, time.Duration(r.TimeoutMS)*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.Argv[0], r.Argv[1:]...)
	cmd.Env = append([]string{}, r.Env...)
	cmd.Dir = r.Cwd
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Credential: &syscall.Credential{Uid: *r.UID, Gid: *r.GID, Groups: []uint32{}}}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if err == syscall.ESRCH {
			return nil
		}
		return err
	}
	cmd.WaitDelay = 500 * time.Millisecond
	o := &output{remaining: r.MaxOutputBytes}
	cmd.Stdout = stream{o: o}
	cmd.Stderr = stream{o: o, stderr: true}
	if err := cmd.Start(); err != nil {
		return ExecResult{}, err
	}
	err := cmd.Wait()
	// Kill ordinary children remaining in the process group after the leader exits.
	// A tenant may deliberately escape a process group; this is not a guest sandbox.
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	result := ExecResult{Stdout: o.stdout, Stderr: o.stderr, ExitCode: cmd.ProcessState.ExitCode(), TimedOut: errors.Is(ctx.Err(), context.DeadlineExceeded), Canceled: errors.Is(ctx.Err(), context.Canceled), Truncated: o.truncated}
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) && !errors.Is(err, exec.ErrWaitDelay) && ctx.Err() == nil {
			return ExecResult{}, err
		}
	}
	return result, nil
}
