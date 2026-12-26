package hostruntime

import (
	"context"
	"errors"
	"fmt"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestCheckpointClockSyncRequiresFreshPureAcknowledgementAndObservation(t *testing.T) {
	for _, kind := range []string{"valid", "mixed", "wrong_ack", "early_ack", "stale_ack", "stale_clock", "bad_exec"} {
		t.Run(kind, func(t *testing.T) {
			instant := time.Date(2026, 11, 14, 20, 0, 0, 123, time.UTC)
			clock := instant
			calls := 0
			err := checkpointSyncClock(context.Background(), func(_ context.Context, q guestprotocol.Request) (guestprotocol.Response, error) {
				calls++
				r := guestprotocol.Response{Version: 1, ID: q.ID}
				if calls == 1 {
					if q.Op != "clock_sync" || q.Clock == nil || q.Exec != nil || q.Clock.UnixSeconds != instant.Unix() {
						t.Fatal("wrong sync request")
					}
					value := *q.Clock
					r.Clock = &value
					switch kind {
					case "mixed":
						r.Exec = &guestprotocol.ExecResult{}
					case "wrong_ack":
						r.Clock.UnixSeconds--
					case "early_ack":
						clock = clock.Add(-time.Nanosecond)
					case "stale_ack":
						clock = clock.Add(4 * time.Second)
					}
				} else {
					if q.Op != "exec" || q.Clock != nil || q.Exec == nil || len(q.Exec.Argv) != 3 || q.Exec.Argv[2] != "+%s" || q.Exec.UID == nil || *q.Exec.UID != 0 || q.Exec.GID == nil || *q.Exec.GID != 0 || q.Exec.Cwd != "/" || q.Exec.Env == nil || len(q.Exec.Env) != 0 {
						t.Fatal("wrong clock observation request")
					}
					seconds := instant.Unix()
					if kind == "stale_clock" {
						seconds -= 30
					}
					r.Exec = &guestprotocol.ExecResult{Stdout: []byte(fmt.Sprintf("%d\n", seconds))}
					if kind == "bad_exec" {
						r.Exec.Truncated = true
					}
				}
				return r, nil
			}, func() time.Time { return clock })
			if kind == "valid" {
				if err != nil || calls != 2 {
					t.Fatal(err, calls)
				}
			} else if err == nil {
				t.Fatal("unsafe clock evidence accepted")
			}
			if (kind == "mixed" || kind == "wrong_ack" || kind == "early_ack" || kind == "stale_ack") && calls != 1 {
				t.Fatal("continued after invalid acknowledgement")
			}
		})
	}
}

// Synthetic UTC samples exercise wall-clock order and the full two-request
// budget. They do not simulate a host clock step under a Go monotonic clock.
func TestCheckpointClockSampleOrder(t *testing.T) {
	const limit = 3 * time.Second
	for _, tc := range []struct {
		name             string
		ack, observation time.Duration
		want             error
	}{
		{"same_time", 0, 0, nil},
		{"same_ack_observation", time.Second, time.Second, nil},
		{"observation_before_ack", 2 * time.Second, 2*time.Second - time.Nanosecond, ErrRecoveryRequired},
		{"exact_budget", time.Second, limit, nil},
		{"over_budget", time.Second, limit + time.Nanosecond, ErrRecoveryRequired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sent := time.Unix(1794700000, 0).UTC()
			now := sent
			calls := 0
			err := checkpointSyncClock(t.Context(), func(_ context.Context, q guestprotocol.Request) (guestprotocol.Response, error) {
				calls++
				r := guestprotocol.Response{Version: guestprotocol.Version, ID: q.ID}
				switch calls {
				case 1:
					if q.Op != "clock_sync" || q.Clock == nil {
						t.Fatal("expected clock setter")
					}
					now = sent.Add(tc.ack)
					r.Clock = q.Clock
				case 2:
					if q.Op != "exec" {
						t.Fatal("expected clock observation")
					}
					now = sent.Add(tc.observation)
					// Keep the guest sample fresh even when the host sequence
					// is invalid, so only the sampling window can refuse it.
					r.Exec = &guestprotocol.ExecResult{Stdout: []byte(fmt.Sprintf("%d\n", now.Unix()))}
				default:
					t.Fatal("unexpected clock retry")
				}
				return r, nil
			}, func() time.Time { return now })
			if !errors.Is(err, tc.want) || calls != 2 {
				t.Fatalf("got %v in %d calls, want %v in two calls", err, calls, tc.want)
			}
		})
	}
}

func TestCheckpointClockCapabilityRejectsMixedResponse(t *testing.T) {
	r := guestprotocol.Response{Version: 1, ID: "ready", Capabilities: []string{"exec-v1", "clock-sync-v1"}}
	if !checkpointClockReady(r, "ready", "12345678-1234-1234-1234-123456789abc") {
		t.Fatal("valid readiness refused")
	}
	r.Clock = &guestprotocol.ClockRequest{}
	if checkpointClockReady(r, "ready", "12345678-1234-1234-1234-123456789abc") {
		t.Fatal("mixed readiness accepted")
	}
}

func TestCheckpointClockReadyAcceptsBoundRealReadinessMetadata(t *testing.T) {
	boot := "12345678-1234-1234-1234-123456789abc"
	base := guestprotocol.Response{Version: 1, ID: "ready", Capabilities: []string{"ready", "exec-v1", "clock-sync-v1", "pty-v1", guestprotocol.ShutdownCapability}, PTYAgentEpoch: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ShutdownBootID: boot}
	if !checkpointClockReady(base, "ready", boot) {
		t.Fatal("legitimate guest readiness rejected")
	}
	for _, mutate := range []func(*guestprotocol.Response){
		func(r *guestprotocol.Response) { r.PTYAgentEpoch = "bad" },
		func(r *guestprotocol.Response) { r.PTYAgentEpoch = "" },
		func(r *guestprotocol.Response) { r.ShutdownBootID = "12345678-1234-1234-1234-123456789abd" },
		func(r *guestprotocol.Response) { r.ShutdownBootID = "" },
		func(r *guestprotocol.Response) { r.Capabilities = []string{"clock-sync-v1"} },
		func(r *guestprotocol.Response) { r.Exec = &guestprotocol.ExecResult{} },
	} {
		r := base
		mutate(&r)
		if checkpointClockReady(r, "ready", boot) {
			t.Fatal("inconsistent or mixed readiness accepted")
		}
	}
}

func TestCheckpointClockReadyChecksOptionalCapabilities(t *testing.T) {
	const boot = "12345678-1234-1234-1234-123456789abc"
	base := guestprotocol.Response{
		Version: 1, ID: "ready",
		Capabilities:  []string{"ready", "exec-v1", "clock-sync-v1", "pty-v1", guestprotocol.NetworkRebindCapability, guestprotocol.AndroidCapability},
		PTYAgentEpoch: strings.Repeat("a", 32), NetworkBootID: boot,
		AndroidBootID: boot, AndroidProfileSHA256: strings.Repeat("b", 64),
	}
	if !checkpointClockReady(base, "ready", boot) {
		t.Fatal("valid network and Android readiness refused")
	}
	for name, mutate := range map[string]func(*guestprotocol.Response){
		"missing_exec":         func(r *guestprotocol.Response) { r.Capabilities = slices.Delete(r.Capabilities, 1, 2) },
		"missing_network":      func(r *guestprotocol.Response) { r.Capabilities = slices.Delete(r.Capabilities, 4, 5) },
		"missing_android":      func(r *guestprotocol.Response) { r.Capabilities = r.Capabilities[:5] },
		"missing_network_boot": func(r *guestprotocol.Response) { r.NetworkBootID = "" },
		"wrong_network_boot":   func(r *guestprotocol.Response) { r.NetworkBootID = "12345678-1234-1234-1234-123456789abd" },
		"wrong_android_boot":   func(r *guestprotocol.Response) { r.AndroidBootID = "12345678-1234-1234-1234-123456789abd" },
		"missing_android_boot": func(r *guestprotocol.Response) { r.AndroidBootID = "" },
		"invalid_profile":      func(r *guestprotocol.Response) { r.AndroidProfileSHA256 = "bad" },
		"network_state":        func(r *guestprotocol.Response) { r.NetworkState = &guestprotocol.NetworkState{} },
		"network":              func(r *guestprotocol.Response) { r.Network = &guestprotocol.NetworkRebindResult{} },
		"android":              func(r *guestprotocol.Response) { r.Android = &guestprotocol.AndroidReadiness{} },
		"job":                  func(r *guestprotocol.Response) { r.ExecJob = &guestprotocol.ExecJobStatus{} },
	} {
		t.Run(name, func(t *testing.T) {
			r := base
			r.Capabilities = slices.Clone(base.Capabilities)
			mutate(&r)
			if checkpointClockReady(r, "ready", boot) {
				t.Fatal("inconsistent readiness accepted")
			}
		})
	}
}

func TestCheckpointClockSyncFramedResponses(t *testing.T) {
	now := time.Unix(1794700000, 0)
	for name, add := range map[string]func(*guestprotocol.Response){
		"valid":           nil,
		"network_state":   func(r *guestprotocol.Response) { r.NetworkState = &guestprotocol.NetworkState{} },
		"network":         func(r *guestprotocol.Response) { r.Network = &guestprotocol.NetworkRebindResult{} },
		"network_boot":    func(r *guestprotocol.Response) { r.NetworkBootID = "12345678-1234-1234-1234-123456789abc" },
		"android":         func(r *guestprotocol.Response) { r.Android = &guestprotocol.AndroidReadiness{} },
		"android_boot":    func(r *guestprotocol.Response) { r.AndroidBootID = "12345678-1234-1234-1234-123456789abc" },
		"android_profile": func(r *guestprotocol.Response) { r.AndroidProfileSHA256 = strings.Repeat("b", 64) },
		"job":             func(r *guestprotocol.Response) { r.ExecJob = &guestprotocol.ExecJobStatus{} },
	} {
		for _, stage := range []string{"clock_sync", "exec"} {
			t.Run(stage+"/"+name, func(t *testing.T) {
				calls := 0
				err := checkpointSyncClock(context.Background(), func(ctx context.Context, request guestprotocol.Request) (guestprotocol.Response, error) {
					calls++
					path := fakeGuest(t, "OK 12345\n", func(conn net.Conn) {
						var q guestprotocol.Request
						if err := guestprotocol.ReadFrame(conn, &q); err != nil {
							t.Error(err)
							return
						}
						r := guestprotocol.Response{Version: 1, ID: q.ID, Clock: q.Clock}
						if q.Op == "exec" {
							r.Exec = &guestprotocol.ExecResult{Stdout: []byte("1794700000\n")}
						}
						if q.Op == stage && add != nil {
							add(&r)
						}
						if err := guestprotocol.WriteFrame(conn, r); err != nil {
							t.Error(err)
						}
					})
					return guestRequest(ctx, path, request)
				}, func() time.Time { return now })
				wantCalls := 2
				var wantErr error
				if add != nil {
					wantErr = ErrRecoveryRequired
					if stage == "clock_sync" {
						wantCalls = 1
					}
				}
				if !errors.Is(err, wantErr) || calls != wantCalls {
					t.Fatalf("got %v in %d calls, want %v in %d", err, calls, wantErr, wantCalls)
				}
			})
		}
	}
}
