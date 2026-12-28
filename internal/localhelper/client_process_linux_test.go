//go:build linux

package localhelper

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func processListener(t *testing.T, mode string) (context.Context, string, int) {
	t.Helper()
	// Bind in a child so the peer is never the container's PID 1.
	const child = "SHAPEBOX_TEST_PROBE_LISTENER"
	if reply := os.Getenv(child); reply != "" {
		listener, err := net.Listen("unix", "helper.sock")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		server := http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if r.URL.Path == candidateLimitsPath {
				c := limitsFixture()
				switch reply {
				case "valid":
					serveCandidateLimits(w, r, func(context.Context, string) (hostruntime.CandidateLimits, error) { return c, nil })
				case "duplicate":
					b, _ := json.Marshal(c)
					io.WriteString(w, `{"version":1,`+string(b[1:]))
				case "stale":
					c.Challenge = c.ProfileSHA256
					json.NewEncoder(w).Encode(c)
				case "trailing":
					json.NewEncoder(w).Encode(c)
					io.WriteString(w, "{}")
				default:
					json.NewEncoder(w).Encode(stoppedStackFixture())
				}
				return
			}
			if r.RequestURI == stoppedStackPath {
				switch reply {
				case "generation":
					json.NewEncoder(w).Encode(runtimeObservation())
				case "duplicate":
					b, _ := json.Marshal(stoppedStackFixture())
					io.WriteString(w, `{"version":1,`+string(b[1:]))
				default:
					json.NewEncoder(w).Encode(stoppedStackFixture())
					if reply == "trailing" {
						io.WriteString(w, "{}")
					}
				}
				return
			}
			if reply != "probe" && r.RequestURI == "/v1/linux-smoke/generation" {
				g := runtimeObservation()
				if reply == "invalid" {
					g.Ready = true
				}
				json.NewEncoder(w).Encode(g)
				if reply == "trailing" {
					io.WriteString(w, "{}")
				}
				return
			}
			if reply != "probe" || r.RequestURI != "/v1/probe" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			json.NewEncoder(w).Encode(validProbe())
		})}
		if _, err := os.Stdout.WriteString("!"); err != nil {
			t.Fatal(err)
		}
		t.Fatal(server.Serve(listener))
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, "/proc/self/exe", "-test.timeout=15s", "-test.run=^TestProbeProcess$")
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), child+"="+mode)
	cmd.Stderr = os.Stderr
	ready, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
	})
	var signal [1]byte
	if _, err := io.ReadFull(ready, signal[:]); err != nil || signal[0] != '!' {
		t.Fatal("listener did not start", err)
	}

	return ctx, filepath.Join(cmd.Dir, "helper.sock"), cmd.Process.Pid
}

func TestProbeProcess(t *testing.T) {
	ctx, socket, pid := processListener(t, "probe")
	check := ProbeProcess
	probe, err := check(ctx, socket, pid)
	if os.Geteuid() != 0 {
		if err == nil {
			t.Fatal("accepted non-root listener with correct PID")
		}
		// Exercise the transport on non-root CI as well.
		check = func(ctx context.Context, path string, expected int) (ProbeResponse, error) {
			return probeForPeer(ctx, path, clientPeer{uid: uint32(os.Geteuid()), pid: expected})
		}
		probe, err = check(ctx, socket, pid)
	}
	if err != nil || probe.Scope != ProbeScope || probe.Ready || probe.Snapshot.Status != "Blocked" {
		t.Fatal(probe, err)
	}
	for _, invalid := range []int{-1, 0, 1} {
		if _, err := ProbeProcess(ctx, socket, invalid); err == nil {
			t.Fatalf("accepted invalid expected PID %d", invalid)
		}
	}
	stopped, stop := context.WithCancel(ctx)
	stop()
	if _, err := check(stopped, socket, pid); err == nil {
		t.Fatal("accepted canceled probe")
	}

	requireReplacementRefusal(t, ctx, socket, func() error {
		_, err := check(ctx, socket, pid)
		return err
	})
}

func requireReplacementRefusal(t *testing.T, ctx context.Context, socket string, check func() error) {
	t.Helper()
	// Keep the original listener alive while a process with the same UID
	// binds its name. The replacement must receive no HTTP bytes.
	if err := os.Rename(socket, socket+".original"); err != nil {
		t.Fatal(err)
	}
	replacement, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer replacement.Close()
	if err := check(); err == nil || ctx.Err() != nil {
		t.Fatal("replacement was accepted or rejection waited for timeout")
	}
	deadline := time.Now().Add(time.Second)
	if err := replacement.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	conn, err := replacement.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	var signal [1]byte
	if n, err := conn.Read(signal[:]); n != 0 || err != io.EOF {
		t.Fatalf("expected close before HTTP, read %d bytes, err %v", n, err)
	}
}

func TestGenerationProcess(t *testing.T) {
	for _, mode := range []string{"valid", "invalid", "trailing"} {
		t.Run(mode, func(t *testing.T) {
			ctx, socket, pid := processListener(t, mode)
			check := GenerationProcess
			requireZero := func(g hostruntime.GenerationObservation, err error) {
				t.Helper()
				if err == nil || !reflect.DeepEqual(g, hostruntime.GenerationObservation{}) {
					t.Fatal("expected refusal without generation evidence", err)
				}
			}
			if os.Geteuid() != 0 {
				requireZero(GenerationProcess(ctx, socket, pid))
				// Exercise the transport on non-root CI without relaxing the public API.
				check = func(ctx context.Context, path string, expected int) (hostruntime.GenerationObservation, error) {
					return generationForPeer(ctx, path, clientPeer{uid: uint32(os.Geteuid()), pid: expected})
				}
			}
			got, err := check(ctx, socket, pid)
			if mode != "valid" {
				requireZero(got, err)
				return
			}
			if err != nil || !reflect.DeepEqual(got, runtimeObservation()) {
				t.Fatal("unexpected generation observation", err)
			}
			for _, invalid := range []int{-1, 0, 1} {
				requireZero(GenerationProcess(ctx, socket, invalid))
			}
			canceled, cancel := context.WithCancel(ctx)
			cancel()
			requireZero(check(canceled, socket, pid))
			requireReplacementRefusal(t, ctx, socket, func() error {
				got, err := check(ctx, socket, pid)
				requireZero(got, err)
				return err
			})
		})
	}
}

func TestStoppedStackProcess(t *testing.T) {
	for _, mode := range []string{"valid", "generation", "duplicate", "trailing"} {
		t.Run(mode, func(t *testing.T) {
			ctx, socket, pid := processListener(t, mode)
			check := StoppedStackProcess
			requireZero := func(g hostruntime.StoppedStackObservation, err error) {
				t.Helper()
				if err == nil || g != (hostruntime.StoppedStackObservation{}) {
					t.Fatal("expected refusal without stack evidence", err)
				}
			}
			if os.Geteuid() != 0 {
				requireZero(check(ctx, socket, pid))
				check = func(ctx context.Context, path string, expected int) (hostruntime.StoppedStackObservation, error) {
					return stoppedStackForPeer(ctx, path, clientPeer{uid: uint32(os.Geteuid()), pid: expected})
				}
			}
			got, err := check(ctx, socket, pid)
			if mode != "valid" {
				requireZero(got, err)
				return
			}
			if err != nil || got != stoppedStackFixture() {
				t.Fatal("unexpected stopped stack observation", err)
			}
			for _, invalid := range []int{-1, 0, 1} {
				requireZero(StoppedStackProcess(ctx, socket, invalid))
			}
			canceled, cancel := context.WithCancel(ctx)
			cancel()
			requireZero(check(canceled, socket, pid))
			requireReplacementRefusal(t, ctx, socket, func() error {
				got, err := check(ctx, socket, pid)
				requireZero(got, err)
				return err
			})
		})
	}
}

func TestCandidateLimitsProcess(t *testing.T) {
	for _, mode := range []string{"valid", "duplicate", "stale", "trailing", "stack"} {
		t.Run(mode, func(t *testing.T) {
			ctx, path, pid := processListener(t, mode)
			want := limitsFixture()
			zero := func(got hostruntime.CandidateLimits, err error) {
				t.Helper()
				if err == nil || got != (hostruntime.CandidateLimits{}) {
					t.Fatal("unexpected candidate evidence")
				}
			}
			check := CandidateLimitsProcess
			if os.Geteuid() != 0 {
				zero(check(ctx, path, pid, want.Challenge))
				check = func(ctx context.Context, path string, pid int, q string) (hostruntime.CandidateLimits, error) {
					return candidateLimitsForPeer(ctx, path, clientPeer{uid: uint32(os.Geteuid()), pid: pid}, q)
				}
			}
			got, err := check(ctx, path, pid, want.Challenge)
			if mode != "valid" {
				zero(got, err)
				return
			}
			if err != nil || got != want {
				t.Fatal(err, got)
			}
			zero(CandidateLimitsProcess(ctx, path, 1, want.Challenge))
			zero(check(ctx, path, pid, ""))
			requireReplacementRefusal(t, ctx, path, func() error { g, e := check(ctx, path, pid, want.Challenge); zero(g, e); return e })
		})
	}
}
