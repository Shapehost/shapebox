package nodeclient

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Exercise the actual enrolled service, sequence persistence and mutual TLS
// transport. A deferred qualification makes the release ordering observable.
func TestHeldRollbackHeartbeat(t *testing.T) {
	for _, name := range []string{
		"released", "retired_after_confirmation", "lost_before_confirmation", "lost_channel", "lost_selector", "missing_release", "no_deadline", "long_deadline", "wrong_node", "wrong_sequence",
		"wrong_certificate", "wrong_expiry", "wrong_generation", "failed_probe", "changed_invocation",
		"preflight_blocked", "preflight_reboot", "preflight_unavailable",
		"pending", "ack", "temp", "lost_reply", "wrong_echo", "wrong_echo_generation", "pending_echo",
		"wrong_reply_sequence", "release_error", "canceled", "late_marker", "late_identity",
	} {
		t.Run(name, func(t *testing.T) {
			id := strings.Repeat("a", 32)
			t.Setenv("INVOCATION_ID", id)
			g := testQualificationObservation()
			var posts, releases, challenges atomic.Int32
			var released atomic.Bool
			open, dir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/nodes/qualification/challenge" {
					challenges.Add(1)
					if !released.Load() {
						t.Error("qualification before rollback release")
					}
					http.Error(w, "deferred", http.StatusServiceUnavailable)
					return
				}
				var req struct {
					Sequence     int64           `json:"sequence"`
					Capabilities json.RawMessage `json:"capabilities"`
				}
				if r.Method != http.MethodPost || r.URL.Path != "/v1/nodes/heartbeat" || json.NewDecoder(r.Body).Decode(&req) != nil {
					t.Error("unexpected request")
					http.Error(w, "unexpected", http.StatusBadRequest)
					return
				}
				n := posts.Add(1)
				if req.Sequence != int64(n) || n > 1 && !released.Load() {
					t.Error("unexpected heartbeat sequence or retry", req.Sequence)
				}
				generation, invocation, valid := upgradegrant.ParseRollbackCapabilities(req.Capabilities)
				if n == 1 && (!valid || generation != g.SHA256 || invocation != id) {
					t.Error("missing restored generation or invocation")
				}
				var caps map[string]any
				if json.Unmarshal(req.Capabilities, &caps) != nil {
					t.Error("malformed capabilities")
				}
				if _, exists := caps["service_upgrade"]; exists {
					t.Error("rollback advertised pending upgrade")
				}
				if _, exists := caps["service_invocation_id"]; exists && n > 1 {
					t.Error("restart evidence repeated")
				}
				switch name {
				case "lost_reply":
					panic(http.ErrAbortHandler)
				case "wrong_echo":
					caps["service_invocation_id"] = strings.Repeat("b", 32)
				case "wrong_echo_generation":
					caps["host_generation_sha256"] = strings.Repeat("b", 64)
				case "pending_echo":
					caps["service_upgrade"] = nil
				case "wrong_reply_sequence":
					req.Sequence++
				}
				json.NewEncoder(w).Encode(map[string]any{"id": commandTestNode, "state": "Validating", "sequence": req.Sequence, "capabilities": caps})
			}))
			initial := open()
			cfg := initial.cfg
			initial.Close()
			cfg.ExpectedNodeID = commandTestNode
			c, pending, err := openService(cfg, uint32(os.Geteuid()), uint32(os.Getegid()), openClient)
			if err != nil || pending || c.restartSource == nil {
				t.Fatal("expected marker-free service", err)
			}
			defer c.Close()
			var preflights, generations atomic.Int32
			var preflightErr error
			status := "PreflightPassed"
			switch name {
			case "preflight_blocked":
				status = "Blocked"
			case "preflight_reboot":
				status = "NeedsReboot"
			case "preflight_unavailable":
				status, preflightErr = "", errors.New("preflight unavailable")
			}
			probeFailure := status != "PreflightPassed" || name == "failed_probe"
			// The held sequence is consumed before preflight, even if no POST follows.
			checkSaved := func() {
				t.Helper()
				raw := readStateFile(t, cfg)
				defer clear(raw)
				var saved struct {
					Sequence      int64           `json:"sequence"`
					Qualification json.RawMessage `json:"qualification"`
				}
				if json.Unmarshal(raw, &saved) != nil || saved.Sequence != 1 || saved.Qualification != nil {
					t.Fatal("expected only the first sequence persisted without qualification")
				}
			}
			configure := func() {
				c.cfg.HelperSocket, c.cfg.AutoQualification = "/fixture", true
				c.SetHelperProbe(func(context.Context, string) (string, error) {
					preflights.Add(1)
					if probeFailure {
						checkSaved()
					}
					return status, preflightErr
				})
				c.SetQualificationHelpers(func(context.Context, string) (hostruntime.GenerationObservation, error) {
					generations.Add(1)
					if probeFailure && preflights.Load() != 1 {
						t.Fatal("generation probe out of order")
					}
					if name == "failed_probe" {
						return hostruntime.GenerationObservation{}, errors.New("generation unavailable")
					}
					return g, nil
				}, func(context.Context, string, string) (hostruntime.Receipt, error) {
					t.Fatal("unexpected qualification smoke")
					return hostruntime.Receipt{}, nil
				})
			}
			configure()
			leaf, err := installedLeaf(c.state.CertificatePEM)
			if err != nil || leaf == nil {
				t.Fatal("fixture certificate", err)
			}
			now := time.Now().UTC()
			reg := upgradegrant.RollbackHeartbeatRegistration{
				Node: commandTestNode, Certificate: sha256.Sum256(leaf.Raw), Expires: leaf.NotAfter,
				Sequence: 1, Generation: g.SHA256, SourceGeneration: strings.Repeat("1", 64),
				Binding:          upgradegrant.ReplayBinding{FromReceiptSHA256: strings.Repeat("2", 64), PlanSHA256: strings.Repeat("3", 64), AuthorizationSHA256: strings.Repeat("4", 64)},
				IssuerHeadSHA256: strings.Repeat("5", 64), RollbackIntentSHA256: strings.Repeat("6", 64),
				Intent: now.Add(-time.Minute), RollbackIntent: now.Add(-time.Second),
			}
			if !reg.Valid() {
				t.Fatal("invalid rollback fixture")
			}
			writeMarker := func(file string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(dir, file), []byte("{}"), 0400); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			live := true
			h := &rollbackHold{registration: reg, invocation: id, release: func(step context.Context, intact func() error) error {
				if releases.Add(1) != 1 || posts.Load() != 1 || challenges.Load() != 0 || step.Err() != nil || intact == nil || intact() != nil {
					t.Fatal("unverified release or wrong order")
				}
				if !c.mu.TryLock() {
					t.Fatal("release under identity lock")
				}
				progress, seq := c.state.Qualification, c.state.Sequence
				c.mu.Unlock()
				if progress != nil || seq != 1 {
					t.Fatal("release before persistence or after qualification")
				}
				switch name {
				case "lost_before_confirmation":
					live = false
					return intact()
				case "retired_after_confirmation":
					released.Store(true)
					live = false
					return nil
				case "release_error":
					return errors.New("no control-plane confirmation")
				case "canceled":
					cancel()
				case "late_marker":
					writeMarker(ServiceUpgradePendingFile)
				case "late_identity":
					c.mu.Lock()
					c.state.KeyPEM = nil
					c.mu.Unlock()
				default:
					released.Store(true)
					return nil
				}
				if intact() == nil {
					t.Error("release did not detect lost continuity")
				}
				// Even a successful callback cannot override the final recheck.
				return nil
			}}
			var wantPosts, wantReleases int32
			switch name {
			case "missing_release":
				h.release = nil
			case "no_deadline":
				ctx = context.Background()
			case "long_deadline":
				long, stop := context.WithTimeout(t.Context(), 5*time.Minute)
				defer stop()
				ctx = long
			case "wrong_node":
				h.registration.Node = strings.Repeat("b", 32)
			case "wrong_sequence":
				h.registration.Sequence++
			case "wrong_certificate":
				h.registration.Certificate[0] ^= 1
			case "wrong_expiry":
				h.registration.Expires = leaf.NotAfter.Add(-time.Second)
			case "wrong_generation":
				h.registration.Generation = strings.Repeat("b", 64)
			case "changed_invocation":
				t.Setenv("INVOCATION_ID", strings.Repeat("b", 32))
			case "pending":
				writeMarker(ServiceUpgradePendingFile)
			case "ack":
				writeMarker(upgradeAckName)
			case "temp":
				writeMarker(upgradeAckTemp)
			case "lost_reply", "wrong_echo", "wrong_echo_generation", "pending_echo", "wrong_reply_sequence":
				wantPosts = 1
			case "released", "retired_after_confirmation", "lost_before_confirmation", "release_error", "canceled", "late_marker", "late_identity":
				wantPosts, wantReleases = 1, 1
			}
			success := name == "released" || name == "retired_after_confirmation"
			if success || name == "lost_before_confirmation" || name == "lost_channel" || name == "lost_selector" {
				c.Close()
				h.selected = func() bool { return live }
				release := h.release
				h.release = nil
				dials, closed := 0, 0
				h.connect = func(context.Context) (func(context.Context, func() error) error, func(), error) {
					dials++
					if name == "lost_channel" {
						return nil, nil, errUpgradeHeartbeat
					}
					if name == "lost_selector" {
						live = false
					}
					return release, func() { closed++ }, nil
				}
				c, pending, err = openSelectedService(cfg, uint32(os.Geteuid()), uint32(os.Getegid()), openClient, h)
				if err != nil || !pending || c == nil || c.serviceUpgradePending || !c.rollbackSelected {
					t.Fatal("missing controlled rollback", err)
				}
				defer c.Close()
				configure()
				err = c.StartServiceUpgrade(ctx)
				if dials != 1 || (name != "lost_channel" && closed != 1) || c.StartServiceUpgrade(ctx) == nil {
					t.Fatal("wrong session lifetime")
				}
			} else {
				c.rollbackHold = h
				err = c.Heartbeat(ctx)
			}
			if success {
				if !HeartbeatAccepted(err) || challenges.Load() != 1 || !released.Load() {
					t.Fatal("released heartbeat failed to reach qualification", err)
				}
				if err := c.Heartbeat(t.Context()); !HeartbeatAccepted(err) || posts.Load() != 2 {
					t.Fatal("ordinary heartbeat did not resume", err)
				}
				wantPosts++
			} else {
				if err == nil || HeartbeatAccepted(err) {
					t.Fatal("unreleased heartbeat reported acceptance", err)
				}
				checkProbeFailure := func(err error) {
					t.Helper()
					if !probeFailure {
						return
					}
					checkSaved()
					var wantGenerations int32
					if name == "failed_probe" {
						wantGenerations = 1
					}
					if !errors.Is(err, errUpgradeHeartbeat) || c.state.Sequence != reg.Sequence || c.state.Qualification != nil ||
						posts.Load() != 0 || challenges.Load() != 0 || releases.Load() != 0 || released.Load() {
						t.Fatal("incorrect heartbeat or qualification state after probe refusal", err)
					}
					if preflights.Load() != 1 || generations.Load() != wantGenerations {
						t.Fatal("unexpected preflight or generation probes", preflights.Load(), generations.Load())
					}
				}
				checkProbeFailure(err)
				seq := c.state.Sequence
				retry, stop := context.WithTimeout(t.Context(), 30*time.Second)
				defer stop()
				retryErr := c.Heartbeat(retry)
				if retryErr == nil || HeartbeatAccepted(retryErr) || c.state.Sequence != seq || challenges.Load() != 0 || c.state.Qualification != nil {
					t.Fatal("failed hold permitted retry or qualification", retryErr)
				}
				checkProbeFailure(retryErr)
			}
			if posts.Load() != wantPosts || releases.Load() != wantReleases {
				t.Fatal("unexpected heartbeat posts or releases", posts.Load(), releases.Load())
			}
			for _, file := range []string{ServiceUpgradePendingFile, upgradeAckName, upgradeAckTemp} {
				if file == ServiceUpgradePendingFile && (name == "pending" || name == "late_marker") || file == upgradeAckName && name == "ack" || file == upgradeAckTemp && name == "temp" {
					continue
				}
				if _, err := os.Lstat(filepath.Join(dir, file)); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("unexpected marker or acknowledgement", file)
				}
			}
		})
	}
}
