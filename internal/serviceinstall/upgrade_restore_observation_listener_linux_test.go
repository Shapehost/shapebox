package serviceinstall

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"net"
	"path/filepath"
	"reflect"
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
		{"guard_ready", 0, 0},
		{"guard_first", 1, 1},
		{"guard_second", 2, 2},
		{"guard_third", 3, 3},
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
			var guardLost bool
			observer := modernRestartObserver{
				liveGuard: func(context.Context) error {
					if guardLost {
						return ErrRecoveryRequired
					}
					return nil
				},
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
						case "guard_first", "guard_second", "guard_third":
							guardLost = probes == tc.requests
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
				if tc.name == "guard_ready" {
					guardLost = true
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

func TestObservationListenerPreflight(t *testing.T) {
	for _, fault := range []string{
		"valid", "nil_socket", "closed", "wrong_key", "missing_peer", "no_node", "node_server", "node_client",
		"canceled", "close_during_ready", "cancel_during_ready", "refused", "mutate_roots", "mutate_identity",
	} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			socket, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			journalOK(t, err)
			defer socket.Close()
			client, server := custodyTLSFixture(t)
			l := UpgradeListener{
				Listener: socket, Identity: server.Certificates[0], Roots: server.ClientCAs,
				Peer: sha256.Sum256(client.Certificates[0].Certificate[0]),
			}
			local := sha256.Sum256(l.Identity.Certificate[0])
			roots := l.Roots.Clone()
			enrolled := sha256.Sum256([]byte("node"))
			switch fault {
			case "nil_socket":
				l.Listener = nil
			case "closed":
				journalOK(t, socket.Close())
			case "wrong_key":
				l.Identity.PrivateKey = client.Certificates[0].PrivateKey
			case "missing_peer":
				l.Peer = [32]byte{}
			case "no_node":
				enrolled = [32]byte{}
			case "node_client":
				enrolled = l.Peer
			case "node_server":
				enrolled = local
			case "canceled":
				cancel()
			}
			pinned, pinErr := pinObservationListener(ctx, l, enrolled)
			calls := 0
			err = l.withObservationReady(ctx, enrolled, func(step context.Context, available func(context.Context) bool) error {
				calls++
				if !available(step) {
					t.Fatal("listener unavailable at publication")
				}
				switch fault {
				case "close_during_ready":
					journalOK(t, socket.Close())
					if available(step) {
						t.Fatal("stage guard accepted closed listener during publication")
					}
				case "cancel_during_ready":
					cancel()
				case "refused":
					return ErrRecoveryRequired
				case "mutate_identity":
					l.Identity.Certificate[0][0] ^= 1
				case "mutate_roots":
					cert, err := x509.ParseCertificate(client.Certificates[0].Certificate[0])
					journalOK(t, err)
					l.Roots.AddCert(cert)
				}
				return nil
			})
			switch fault {
			case "valid", "mutate_identity", "mutate_roots":
				if err != nil || pinErr != nil || calls != 1 || pinned.Listener != socket || pinned.Peer != l.Peer ||
					!pinned.Roots.Equal(roots) || sha256.Sum256(pinned.Identity.Certificate[0]) != local {
					t.Fatal("lost listener snapshot", err, pinErr, calls)
				}
			case "close_during_ready", "cancel_during_ready", "refused":
				if pinErr != nil || calls != 1 || err != ErrRecoveryRequired {
					t.Fatal("readiness survived failure", err, pinErr, calls)
				}
			default:
				if pinErr != ErrRecoveryRequired || !reflect.DeepEqual(pinned, UpgradeListener{}) || calls != 0 || err != ErrRecoveryRequired {
					t.Fatal("invalid listener reached readiness", err, pinErr, calls)
				}
			}
		})
	}
}

func TestStageProposal(t *testing.T) {
	for _, name := range []string{"valid", "wrong_plan", "wrong_node", "expired", "envelope", "interrupted", "version", "receipt", "noncanonical"} {
		t.Run(name, func(t *testing.T) {
			f := newUpgradeFixture(t)
			if name != "envelope" {
				f.e.Installed.Config.ResourceEnvelope = false
				f.e.Installed = sealFixture(f.e.Installed)
				f.b.FromPlanSHA256 = f.e.Installed.Digest
				f.e.Generation.ResourceEnvelope = nil
				f.b.GenerationSHA256 = f.e.Generation.SHA256()
				f.a.GenerationSHA256 = f.b.GenerationSHA256
			}
			raw := f.sign(t)
			f.check(t, raw, nil)
			var auth upgradeAuthorization
			if !canonicalUpgradeRecord(string(raw), &auth) {
				t.Fatal("authorization")
			}
			plan := upgradeJournalPlan{1, f.b, auth}
			now, node := f.now, f.e.NodeID
			switch name {
			case "wrong_node":
				node += "other"
			case "expired":
				now = f.a.ExpiresAt
			case "interrupted":
				f.e.Interrupted = true
			case "version":
				plan.Version++
			case "receipt":
				plan.Binding.FromReceiptSHA256 = hash(nil)
			}
			body := string(upgradeJSON(t, plan))
			if name == "noncanonical" {
				body += " "
			}
			o := stageObserver{reviewed: hash([]byte(body)), evidence: f.e}
			if name == "wrong_plan" {
				o.reviewed = hash(nil)
			}
			if o.acceptsProposal(body, node, now) != (name == "valid") {
				t.Fatal("unexpected proposal decision")
			}
		})
	}
}
