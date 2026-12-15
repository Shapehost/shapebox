package hostruntime

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/guestprotocol"
)

func guestRequest(ctx context.Context, path string, request guestprotocol.Request) (guestprotocol.Response, error) {
	var response guestprotocol.Response
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		return response, err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err = conn.SetDeadline(deadline); err != nil {
		return response, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if _, err = conn.Write([]byte("CONNECT 1024\n")); err != nil {
		return response, err
	}
	reader := bufio.NewReaderSize(conn, 64)
	line, err := reader.ReadSlice('\n')
	if err != nil || len(line) > 64 {
		return response, errors.New("invalid vsock handshake")
	}
	raw := strings.TrimSuffix(string(line), "\n")
	portText := strings.TrimPrefix(raw, "OK ")
	port, e := strconv.ParseUint(portText, 10, 32)
	if !strings.HasPrefix(raw, "OK ") || e != nil || port == 0 || strconv.FormatUint(port, 10) != portText {
		return response, errors.New("vsock handshake rejected")
	}
	if err = guestprotocol.WriteFrame(conn, request); err != nil {
		return response, err
	}
	if err = guestprotocol.ReadFrame(reader, &response); err != nil {
		return response, err
	}
	if response.Version != guestprotocol.Version || response.ID != request.ID || response.Error != "" {
		return response, errors.New("guest response rejected")
	}
	return response, nil
}
func guestExec(ctx context.Context, path, id string, argv []string) ([]byte, error) {
	uid, gid := uint32(0), uint32(0)
	response, err := guestRequest(ctx, path, guestprotocol.Request{Version: 1, ID: id, Op: "exec", Exec: &guestprotocol.ExecRequest{Argv: argv, UID: &uid, GID: &gid, Env: []string{}, Cwd: "/", TimeoutMS: 3000, MaxOutputBytes: 4096}})
	if err != nil {
		return nil, err
	}
	e := response.Exec
	if !guestClockOrExecReply(response, id) || response.Clock != nil || e == nil || e.ExitCode != 0 || e.TimedOut || e.Canceled || e.Truncated || len(e.Stdout)+len(e.Stderr) > 4096 {
		return nil, errors.New("guest execution failed")
	}
	return e.Stdout, nil
}

// Readiness, clock and exec probes cannot carry results from other operations.
func guestProbeEnvelope(r guestprotocol.Response, id string) bool {
	return r.Version == 1 && r.ID == id && r.Error == "" &&
		r.File == nil && r.PTY == nil && r.Discover == nil && r.Shutdown == nil &&
		r.Network == nil && r.NetworkState == nil && r.Android == nil && r.ExecJob == nil
}

// Each caller checks its expected result and excludes the other.
func guestClockOrExecReply(r guestprotocol.Response, id string) bool {
	return guestProbeEnvelope(r, id) && len(r.Capabilities) == 0 &&
		r.PTYAgentEpoch == "" && r.ShutdownBootID == "" && r.NetworkBootID == "" &&
		r.AndroidBootID == "" && r.AndroidProfileSHA256 == ""
}
