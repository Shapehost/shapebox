package serviceinstall

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestRestoredObservationListener(t *testing.T) {
	for _, tc := range []struct {
		name             string
		requests, probes int
	}{
		{"success", 3, 3},
		{"ready_refused", 0, 0},
		{"missing_owner", 0, 0},
		{"lost_before_ready", 0, 0},
		{"lost_during_ready", 0, 0},
		{"lost_before_first", 1, 0},
		{"lost_before_second", 2, 1},
		{"lost_before_third", 3, 2},
		{"lost_during_first", 1, 1},
		{"lost_during_second", 2, 2},
		{"lost_during_third", 3, 3},
		{"wrong_ready_registration", 0, 0},
		{"second_process_drift", 2, 2},
		{"third_generation_drift", 3, 3},
		{"marker_during_first_read", 1, 1},
		{"wrong_registration", 1, 0},
		{"canceled", 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newConfiguredLockedCatalogFixture(t, "initial", func(f *upgradeFixture) {
				f.e.CertificateExpires = time.Now().UTC().Truncate(time.Second).Add(time.Hour)
			})
			f := newModernObserverFixture(t, c, 8)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			serve, stop := context.WithCancel(ctx)
			defer stop()
			until, _ := ctx.Deadline()
			now := f.window.from
			var reads, probes, checks int
			var lost atomic.Bool
			lost.Store(tc.name == "lost_before_ready")
			owns := func(step context.Context, helper upgradeHelperProcess) bool {
				if end, ok := step.Deadline(); !ok || end.After(until) || helper != f.helper.process {
					t.Fatal("ownership check used a different deadline or helper")
				}
				checks++
				return !lost.Load()
			}
			observer := modernRestartObserver{
				state: f.state, source: f.source, registration: f.reg, helper: f.helper,
				records: f.records, evidence: f.evidence,
				reader: nodeHealthReader{
					clock: func() (uint64, error) { return now, nil },
					read: func(_ context.Context, cursor string) ([]byte, error) {
						if cursor != "" {
							t.Fatal("listener attempted journal review")
						}
						return encodeHealthJournal(t, f.rows[:1]), nil
					},
				},
				live: runningReportReview{
					observe: func(step context.Context, _ Plan, digest string) (runningUpgradeUnits, error) {
						if end, ok := step.Deadline(); !ok || end.After(until) || digest != f.helper.process.digest {
							t.Fatal("unexpected observation deadline or executable")
						}
						// Each sample starts after two readiness checks and a fresh ownership check.
						if reads%2 == 0 && (checks != 3+2*probes || lost.Load()) {
							t.Fatal("started a sample without current ownership")
						}
						reads++
						u := f.units
						if tc.name == "second_process_drift" && reads > 2 {
							u.nodeProcess.start++
						}
						return u, nil
					},
					generation: func(_ context.Context, pid int) (hostruntime.GenerationObservation, error) {
						if pid != f.helper.process.pid {
							t.Fatal("wrong helper PID")
						}
						probes++
						g := f.proof.Generation
						g.CgroupInode = f.units.cgroupInode
						switch tc.name {
						case "lost_during_first", "lost_during_second", "lost_during_third":
							if probes == tc.requests {
								lost.Store(true)
							}
						case "third_generation_drift":
							if probes == 3 {
								g.WorkspaceInode++
							}
						case "marker_during_first_read":
							journalOK(t, exclusive(filepath.Join(f.state.agent.Name(), upgradeReportMarkerName), []byte("pending"), 0600))
						case "canceled":
							stop()
						}
						return hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: g, SHA256: g.SHA256()}, nil
					},
				},
			}
			o, err := observer.beginSampling(serve)
			journalOK(t, err)
			if !o.beforeStart(serve, now) {
				t.Fatal("unable to pin restart")
			}
			now = f.window.until
			client, server := custodyTLSFixture(t)
			client.NextProtos = []string{upgradegrant.ObservationALPN}
			readyClient := client.Clone()
			readyClient.NextProtos = []string{upgradegrant.ObservationReadyALPN}
			socket, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			journalOK(t, err)
			defer socket.Close()
			listener := UpgradeListener{
				Listener: socket, Identity: server.Certificates[0], Roots: server.ClientCAs,
				Peer: sha256.Sum256(client.Certificates[0].Certificate[0]),
			}
			if tc.name == "missing_owner" {
				// Reject before accepting a connection, even if ownership is supplied on retry.
				step, done := context.WithTimeout(ctx, time.Second)
				defer done()
				ready := func(context.Context) error {
					t.Fatal("readiness without ownership")
					return ErrRecoveryRequired
				}
				if o.serveObservations(step, listener, ready, nil) != ErrRecoveryRequired || !o.serving ||
					o.serveObservations(step, listener, ready, owns) != ErrRecoveryRequired ||
					step.Err() != nil || checks != 0 || reads != 0 || probes != 0 {
					t.Fatal("missing ownership did not consume the attempt immediately")
				}
				return
			}
			pin := sha256.Sum256(server.Certificates[0].Certificate[0])
			reg, readyReg := f.reg, f.reg
			if tc.name == "wrong_ready_registration" {
				readyReg.Sequence++
			}
			if tc.name == "wrong_registration" {
				reg.Sequence++
			}
			type result struct {
				id  string
				err error
			}
			readyResult := make(chan error, 1)
			results := make(chan result, tc.requests)
			go func() {
				defer close(results)
				conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", socket.Addr().String())
				if err != nil {
					readyResult <- err
					return
				}
				err = upgradegrant.CheckObservationReady(ctx, tls.Client(conn, readyClient), pin, readyReg)
				readyResult <- err
				if err != nil {
					return
				}
				for i := range tc.requests {
					// Drop ownership only after receiving the preceding reply.
					switch tc.name {
					case "lost_before_first", "lost_before_second", "lost_before_third":
						if i+1 == tc.requests {
							lost.Store(true)
						}
					}
					conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", socket.Addr().String())
					if err != nil {
						results <- result{err: err}
						return
					}
					id, err := upgradegrant.ReadObservation(ctx, tls.Client(conn, client), pin, reg)
					results <- result{id, err}
					if err != nil {
						return
					}
				}
			}()
			readyCalls := 0
			ready := func(step context.Context) error {
				readyCalls++
				if checks != 1 || lost.Load() || step.Err() != nil || reads != 0 || probes != 0 || readyCalls != 1 {
					t.Fatal("unexpected readiness notification")
				}
				if tc.name == "lost_during_ready" {
					lost.Store(true)
				}
				if tc.name == "ready_refused" {
					return ErrRecoveryRequired
				}
				return nil
			}
			err = o.serveObservations(serve, listener, ready, owns)
			wantReadyCalls := 1
			if tc.name == "wrong_ready_registration" || tc.name == "lost_before_ready" {
				wantReadyCalls = 0
			}
			readyErr := <-readyResult
			if readyCalls != wantReadyCalls || (readyErr == nil) != (tc.requests > 0) || tc.requests == 0 && reads != 0 {
				t.Fatal("unexpected readiness outcome", readyErr, readyCalls, reads)
			}
			count := 0
			for r := range results {
				count++
				if tc.name != "success" && count == tc.requests {
					if r.err == nil || r.id != "" {
						t.Fatal("released failed observation")
					}
				} else if r.err != nil || r.id != f.window.invocation {
					t.Fatal("missing independent invocation", count, r.err)
				}
			}
			if ctx.Err() != nil || count != tc.requests || probes != tc.probes || (err == nil) != (tc.name == "success") {
				t.Fatal("unexpected observation outcome", err, count, probes)
			}
			if lost.Load() && checks != 1+readyCalls+tc.requests+tc.probes {
				t.Fatal("missing ownership refusal", checks)
			}
			if tc.name == "success" && (reads != 6 || checks != 8 || o.units != f.units) {
				t.Fatal("missing fresh process comparisons")
			}
			// A new caller deadline cannot reopen a consumed observation.
			retry, done := context.WithTimeout(ctx, time.Second)
			defer done()
			lost.Store(false)
			before := checks
			if !o.serving || o.serveObservations(retry, listener, ready, owns) == nil || retry.Err() != nil ||
				checks != before || probes != tc.probes || readyCalls != wantReadyCalls {
				t.Fatal("reused listener or waited for another connection")
			}
		})
	}
}
