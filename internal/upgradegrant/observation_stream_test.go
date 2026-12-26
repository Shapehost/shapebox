package upgradegrant

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type observationPipe struct {
	net.Conn
	closed atomic.Bool
}

func (p *observationPipe) Close() error {
	p.closed.Store(true)
	return p.Conn.Close()
}

func TestObservationStream(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	roots, serverCert, clientCert, _ := streamTestCertificates(t, now)
	for _, name := range []string{"wrong_challenge", "wrong_digest", "short_reply", "success", "wrong_reader", "wrong_observer", "installer_protocol", "custody_protocol", "enrolled_reader", "enrolled_observer", "expired", "future", "different_sequence", "different_generation", "different_plan", "invalid_invocation", "sample_error", "sample_canceled"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			serverPin := sha256.Sum256(serverCert.Certificate[0])
			clientPin := sha256.Sum256(clientCert.Certificate[0])
			protocol := ObservationALPN
			_, reviewed := coordinationFixtures()
			reviewed.Intent = now.Add(-2 * time.Minute)
			reviewed.RollbackIntent = now.Add(-time.Minute)
			reviewed.Expires = now.Add(time.Hour)
			switch name {
			case "wrong_reader":
				clientPin[0] ^= 1
			case "wrong_observer":
				serverPin[0] ^= 1
			case "installer_protocol":
				protocol = OperatorALPN
			case "custody_protocol":
				protocol = CustodyALPN
			case "enrolled_reader":
				reviewed.Certificate = clientPin
			case "enrolled_observer":
				reviewed.Certificate = serverPin
			case "expired":
				reviewed.Expires = now.Add(-time.Second)
			case "future":
				reviewed.RollbackIntent = now.Add(time.Minute)
			}
			remote := reviewed
			switch name {
			case "different_sequence":
				remote.Sequence++
			case "different_generation":
				remote.Generation = strings.Repeat("e", 64)
			case "different_plan":
				remote.Binding.PlanSHA256 = strings.Repeat("f", 64)
			}
			if !reviewed.Valid() || !remote.Valid() {
				t.Fatal("invalid fixture")
			}
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			reader, observer := &observationPipe{Conn: a}, &observationPipe{Conn: b}
			client := tls.Client(reader, &tls.Config{
				Certificates: []tls.Certificate{clientCert}, RootCAs: roots, ServerName: "installer.test",
				NextProtos: []string{protocol}, SessionTicketsDisabled: true, MinVersion: tls.VersionTLS13,
			})
			server := tls.Server(observer, &tls.Config{
				Certificates: []tls.Certificate{serverCert}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert,
				NextProtos: []string{protocol}, SessionTicketsDisabled: true, MinVersion: tls.VersionTLS13,
			})
			invocation := strings.Repeat("d", 32)
			calls := 0
			observe := func(step context.Context) (string, error) {
				calls++
				if _, ok := step.Deadline(); !ok || step.Err() != nil {
					t.Error("observer outside bounded sample window")
				}
				switch name {
				case "invalid_invocation":
					return strings.Repeat("0", 32), nil
				case "sample_error":
					return invocation, errors.New("observation unavailable")
				case "sample_canceled":
					cancel()
				}
				return invocation, nil
			}
			done := make(chan error, 1)
			badReply := name == "wrong_challenge" || name == "wrong_digest" || name == "short_reply"
			go func() {
				if !badReply {
					done <- ServeObservation(ctx, server, clientPin, remote, observe)
					return
				}
				done <- func() error {
					s, err := openPinnedSession(ctx, server, clientPin, ObservationALPN)
					if err != nil {
						return err
					}
					defer s.Close()
					req, err := s.Read(ctx)
					if err != nil || len(req) != 64 {
						return errOperatorStream
					}
					switch name {
					case "wrong_challenge":
						req[63] ^= 1
					case "wrong_digest":
						req[0] ^= 1
					case "short_reply":
						req = req[:63]
					}
					return s.Write(ctx, append(req, invocation...))
				}()
			}()
			got, err := ReadObservation(ctx, client, serverPin, reviewed)
			serveErr := <-done
			if ctx.Err() == context.DeadlineExceeded || !reader.closed.Load() || !observer.closed.Load() {
				t.Fatal("exchange timed out or leaked a connection")
			}
			wantCalls := 0
			switch name {
			case "success", "invalid_invocation", "sample_error", "sample_canceled":
				wantCalls = 1
			}
			if calls != wantCalls {
				t.Fatalf("got %d observations, want %d", calls, wantCalls)
			}
			if name == "success" {
				if err != nil || serveErr != nil || got != invocation {
					t.Fatal("missing fresh invocation", err, serveErr)
				}
			} else if err == nil || (serveErr == nil) != badReply || got != "" {
				t.Fatal("released unverified invocation", err, serveErr)
			}
		})
	}
}

func TestObservationReady(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	roots, serverCert, clientCert, _ := streamTestCertificates(t, now)
	for _, name := range []string{"success", "wrong_sequence", "wrong_challenge", "invocation_reply", "read_protocol", "denied", "canceled", "expired", "enrolled"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			_, r := coordinationFixtures()
			r.Intent, r.RollbackIntent, r.Expires = now.Add(-time.Hour), now.Add(-time.Minute), now.Add(time.Hour)
			protocol := ObservationReadyALPN
			clientPin := sha256.Sum256(clientCert.Certificate[0])
			serverPin := sha256.Sum256(serverCert.Certificate[0])
			switch name {
			case "expired":
				r.Expires = now.Add(-time.Second)
			case "enrolled":
				r.Certificate = clientPin
			case "read_protocol":
				protocol = ObservationALPN
			}
			remote := r
			if name == "wrong_sequence" {
				remote.Sequence++
			}
			if !r.Valid() || !remote.Valid() {
				t.Fatal("invalid fixture")
			}
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			client := tls.Client(a, &tls.Config{Certificates: []tls.Certificate{clientCert}, RootCAs: roots, ServerName: "installer.test", NextProtos: []string{protocol}, MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true})
			server := tls.Server(b, &tls.Config{Certificates: []tls.Certificate{serverCert}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert, NextProtos: []string{protocol}, MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true})
			done := make(chan error, 1)
			go func() { done <- CheckObservationReady(ctx, client, serverPin, r) }()
			calls := 0
			malformed := name == "wrong_challenge" || name == "invocation_reply"
			var err error
			if malformed {
				s, e := openPinnedSession(ctx, server, clientPin, ObservationReadyALPN)
				if e != nil {
					t.Fatal(e)
				}
				defer s.Close()
				req, e := s.Read(ctx)
				if e != nil || len(req) != 64 {
					t.Fatal("request", e)
				}
				if name == "wrong_challenge" {
					req[63] ^= 1
				} else {
					req = append(req, strings.Repeat("a", 32)...)
				}
				err = s.Write(ctx, req)
			} else {
				err = ServeObservationReady(ctx, server, clientPin, remote, func(step context.Context) error {
					calls++
					if name == "denied" {
						return errOperatorStream
					}
					if name == "canceled" {
						cancel()
					}
					return step.Err()
				})
			}
			got := <-done
			want := 0
			if name == "success" || name == "denied" || name == "canceled" {
				want = 1
			}
			if (got == nil) != (name == "success") || (err == nil) != (name == "success" || malformed) || calls != want || ctx.Err() == context.DeadlineExceeded {
				t.Fatal("unexpected readiness outcome", got, err, calls)
			}
		})
	}
}
