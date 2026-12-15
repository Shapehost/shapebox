package hostruntime

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"

	"github.com/shapehost/shapebox/internal/guestfile"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"github.com/shapehost/shapebox/internal/guestpty"
)

// The checkpoint boot and disk probes follow clock sync. Their stdout
// cannot establish readiness when another operation shares the reply.
func TestGuestExecRejectsMixedProbeResults(t *testing.T) {
	for _, id := range []string{"boot-id", "persistent-block"} {
		for name, mix := range map[string]func(*guestprotocol.Response){
			"valid":           nil,
			"capabilities":    func(r *guestprotocol.Response) { r.Capabilities = []string{"exec-v1"} },
			"clock":           func(r *guestprotocol.Response) { r.Clock = &guestprotocol.ClockRequest{} },
			"file":            func(r *guestprotocol.Response) { r.File = &guestfile.Result{} },
			"pty":             func(r *guestprotocol.Response) { r.PTY = &guestpty.Result{} },
			"discover":        func(r *guestprotocol.Response) { r.Discover = &guestpty.DiscoveryResult{} },
			"epoch":           func(r *guestprotocol.Response) { r.PTYAgentEpoch = "other" },
			"job":             func(r *guestprotocol.Response) { r.ExecJob = &guestprotocol.ExecJobStatus{} },
			"network":         func(r *guestprotocol.Response) { r.Network = &guestprotocol.NetworkRebindResult{} },
			"network_state":   func(r *guestprotocol.Response) { r.NetworkState = &guestprotocol.NetworkState{} },
			"network_boot":    func(r *guestprotocol.Response) { r.NetworkBootID = "other" },
			"shutdown":        func(r *guestprotocol.Response) { r.Shutdown = &guestprotocol.ShutdownResult{} },
			"shutdown_boot":   func(r *guestprotocol.Response) { r.ShutdownBootID = "other" },
			"android":         func(r *guestprotocol.Response) { r.Android = &guestprotocol.AndroidReadiness{} },
			"android_boot":    func(r *guestprotocol.Response) { r.AndroidBootID = "other" },
			"android_profile": func(r *guestprotocol.Response) { r.AndroidProfileSHA256 = "other" },
		} {
			t.Run(id+"/"+name, func(t *testing.T) {
				want := []byte("01234567-89ab-cdef-0123-456789abcdef\n")
				if id == "persistent-block" {
					want = []byte("0123456789abcdef0123456789abcdef\n")
				}
				path := fakeGuest(t, "OK 42\n", func(conn net.Conn) {
					var q guestprotocol.Request
					if err := guestprotocol.ReadFrame(conn, &q); err != nil || q.ID != id || q.Op != "exec" || q.Exec == nil {
						t.Error("unexpected probe request", err)
						return
					}
					r := guestprotocol.Response{Version: 1, ID: id, Exec: &guestprotocol.ExecResult{Stdout: want}}
					if mix != nil {
						mix(&r)
					}
					if err := guestprotocol.WriteFrame(conn, r); err != nil {
						t.Error(err)
					}
				})
				got, err := guestExec(t.Context(), path, id, []string{"/bin/busybox", "true"})
				if mix == nil {
					if err != nil || !bytes.Equal(got, want) {
						t.Fatal("valid probe rejected", err)
					}
				} else if err == nil || err.Error() != "guest execution failed" || got != nil {
					t.Fatal("expected mixed reply refusal without runtime evidence", err)
				}
			})
		}
	}
}

// Exercise a second explicit probe on the same socket path after EOF.
// Neither exchange executes a command or touches a guest.
func TestGuestExecReconnectAfterPartialProbe(t *testing.T) {
	const boot = "12345678-1234-1234-1234-123456789abc\n"
	respond := func(partial bool) func(net.Conn) {
		return func(conn net.Conn) {
			var q guestprotocol.Request
			if err := guestprotocol.ReadFrame(conn, &q); err != nil || q.ID != "boot-id" || q.Op != "exec" || q.Exec == nil {
				t.Error("wrong probe", err)
				return
			}
			var frame bytes.Buffer
			if err := guestprotocol.WriteFrame(&frame, guestprotocol.Response{Version: 1, ID: q.ID, Exec: &guestprotocol.ExecResult{Stdout: []byte(boot)}}); err != nil {
				t.Error(err)
				return
			}
			b := frame.Bytes()
			if partial {
				b = b[:len(b)-1]
			}
			if _, err := conn.Write(b); err != nil {
				t.Error(err)
				return
			}
		}
	}
	path := fakeGuest(t, "OK 42\n", respond(true), respond(false))
	probe := func() ([]byte, error) {
		return guestExec(t.Context(), path, "boot-id", []string{"/bin/busybox", "cat", "/proc/sys/kernel/random/boot_id"})
	}
	if got, err := probe(); !errors.Is(err, io.ErrUnexpectedEOF) || got != nil {
		t.Fatal("expected truncated frame with no boot ID", err)
	}
	if got, err := probe(); err != nil || string(got) != boot {
		t.Fatal("fresh probe failed", err)
	}
}
