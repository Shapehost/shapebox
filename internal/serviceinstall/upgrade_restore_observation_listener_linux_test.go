package serviceinstall

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"net"
	"path/filepath"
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
			var reads, probes int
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
				for range tc.requests {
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
				if step.Err() != nil || reads != 0 || probes != 0 || readyCalls != 1 {
					t.Fatal("unexpected readiness notification")
				}
				if tc.name == "ready_refused" {
					return ErrRecoveryRequired
				}
				return nil
			}
			err = o.serveObservations(serve, listener, ready)
			wantReadyCalls := 1
			if tc.name == "wrong_ready_registration" {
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
			if tc.name == "success" && (reads != 6 || o.units != f.units) {
				t.Fatal("missing fresh process comparisons")
			}
			// A new caller deadline cannot reopen a consumed observation.
			retry, done := context.WithTimeout(ctx, time.Second)
			defer done()
			if o.serveObservations(retry, listener, ready) == nil || retry.Err() != nil || probes != tc.probes || readyCalls != wantReadyCalls {
				t.Fatal("reused listener or waited for another connection")
			}
		})
	}
}
