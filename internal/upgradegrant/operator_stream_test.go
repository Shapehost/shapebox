package upgradegrant

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"reflect"
	"sync/atomic"
	"testing"
	"time"
)

// Signal only after TLS enters the underlying transport. This makes the
// cancellation tests independent of scheduling and timeout races.
type operatorPipe struct {
	net.Conn
	armed   atomic.Bool
	entered chan struct{}
}

func (p *operatorPipe) signal() {
	if p.armed.CompareAndSwap(true, false) {
		close(p.entered)
	}
}
func (p *operatorPipe) Read(b []byte) (int, error)  { p.signal(); return p.Conn.Read(b) }
func (p *operatorPipe) Write(b []byte) (int, error) { p.signal(); return p.Conn.Write(b) }

func streamTestCertificates(t *testing.T, now time.Time) (*x509.CertPool, tls.Certificate, tls.Certificate, tls.Certificate) {
	t.Helper()
	key := func() ed25519.PrivateKey {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return priv
	}
	authority := key()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	issue := func(cert *x509.Certificate, k ed25519.PrivateKey) []byte {
		raw, err := x509.CreateCertificate(rand.Reader, cert, root, k.Public(), authority)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	ca, err := x509.ParseCertificate(issue(root, authority))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	leaf := func(n int64, k ed25519.PrivateKey, usage x509.ExtKeyUsage) tls.Certificate {
		cert := &x509.Certificate{SerialNumber: big.NewInt(n), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(10 * time.Minute), DNSNames: []string{"installer.test"}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
		return tls.Certificate{Certificate: [][]byte{issue(cert, k)}, PrivateKey: k}
	}
	serverKey := key()
	serverCert := leaf(2, serverKey, x509.ExtKeyUsageServerAuth)
	clientCert := leaf(3, key(), x509.ExtKeyUsageClientAuth)
	shared := leaf(4, serverKey, x509.ExtKeyUsageClientAuth)
	return roots, serverCert, clientCert, shared
}

func TestOperatorStream(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	roots, serverCert, clientCert, shared := streamTestCertificates(t, now)
	for _, name := range []string{"enrolled_peer", "enrolled_local", "duplicate_claim", "round_trip", "limit", "wrong_pin", "alpn", "tls12", "no_client_certificate", "unverified_client", "shared_key", "resumed", "expired", "zero_pin", "no_deadline", "canceled", "empty", "oversize", "empty_header", "oversize_header", "truncated", "read_cancel", "write_cancel", "parent_cancel", "closed"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			server := &tls.Config{Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, NextProtos: []string{OperatorALPN}, SessionTicketsDisabled: true}
			client := &tls.Config{Certificates: []tls.Certificate{clientCert}, RootCAs: roots, ServerName: "installer.test", NextProtos: []string{OperatorALPN}, SessionTicketsDisabled: true}
			serverPin := sha256.Sum256(serverCert.Certificate[0])
			clientPin := sha256.Sum256(clientCert.Certificate[0])
			switch name {
			case "alpn":
				server.NextProtos = []string{"other"}
				client.NextProtos = server.NextProtos
			case "tls12":
				server.MaxVersion = tls.VersionTLS12
			case "no_client_certificate":
				server.ClientAuth = tls.NoClientCert
			case "unverified_client":
				server.ClientAuth = tls.RequireAnyClientCert
			case "shared_key":
				client.Certificates = []tls.Certificate{shared}
				clientPin = sha256.Sum256(shared.Certificate[0])
			case "wrong_pin":
				serverPin[0] ^= 1
			}
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			probe := &operatorPipe{Conn: a, entered: make(chan struct{})}
			left, right := tls.Client(probe, client), tls.Server(b, server)
			if name == "no_deadline" || name == "zero_pin" || name == "canceled" {
				var parent context.Context = ctx
				if name == "no_deadline" {
					parent = context.Background()
				}
				if name == "zero_pin" {
					serverPin = [32]byte{}
				}
				if name == "canceled" {
					cancel()
				}
				if got, e := OpenOperatorStream(parent, left, serverPin); e == nil || got != nil {
					t.Fatal("unbounded or unpinned open")
				}
				return
			}
			type result struct {
				stream *OperatorStream
				err    error
			}
			opened := make(chan result, 1)
			go func() { s, e := OpenOperatorStream(ctx, right, clientPin); opened <- result{s, e} }()
			l, le := OpenOperatorStream(ctx, left, serverPin)
			r := <-opened
			defer l.Close()
			defer r.stream.Close()
			switch name {
			case "wrong_pin", "alpn", "tls12", "no_client_certificate", "shared_key":
				if l != nil || le == nil {
					t.Fatal("invalid TLS peer accepted")
				}
				return
			case "unverified_client":
				if r.stream != nil || r.err == nil {
					t.Fatal("unverified client accepted")
				}
				return
			}
			if le != nil || r.err != nil {
				t.Fatal("mutual TLS failed", le, r.err)
			}
			switch name {
			case "enrolled_peer", "enrolled_local", "duplicate_claim":
				f, rollback := coordinationFixtures()
				switch name {
				case "enrolled_peer":
					f.Certificate = serverPin
					if l.ReserveRegistration(CoordinationRegistration{Forward: &f}) {
						t.Fatal("enrolled server accepted")
					}
				case "enrolled_local":
					rollback.Certificate = clientPin
					if l.ReserveRegistration(CoordinationRegistration{Rollback: &rollback}) {
						t.Fatal("enrolled client accepted")
					}
				default:
					copy := *l
					if !l.ReserveRegistration(CoordinationRegistration{Forward: &f}) || copy.ReserveRegistration(CoordinationRegistration{Rollback: &rollback}) {
						t.Fatal("wrong claim lifetime")
					}
				}
				return
			case "resumed", "expired":
				state := left.ConnectionState()
				at := now
				if name == "resumed" {
					state.DidResume = true
				} else {
					at = state.PeerCertificates[0].NotAfter
				}
				if _, ok := operatorDeadline(state, serverPin, at, at.Add(time.Minute), OperatorALPN); ok {
					t.Fatal("invalid TLS session")
				}
				return
			case "round_trip", "limit":
				data := []byte("registration")
				if name == "limit" {
					data = bytes.Repeat([]byte{7}, 16<<10)
				}
				send := func(sender, receiver *OperatorStream, raw []byte) {
					ch := make(chan error, 1)
					go func() { ch <- sender.Write(ctx, raw) }()
					got, e := receiver.Read(ctx)
					if err := <-ch; err != nil || e != nil || !bytes.Equal(got, raw) {
						t.Fatal("frame mismatch", err, e)
					}
				}
				send(l, r.stream, data)
				send(r.stream, l, []byte("confirmation"))
				return
			case "empty", "oversize":
				var raw []byte
				if name == "oversize" {
					raw = make([]byte, 16<<10+1)
				}
				if l.Write(ctx, raw) == nil {
					t.Fatal("invalid frame sent")
				}
				if got, err := r.stream.Read(ctx); got != nil || err == nil {
					t.Fatal("peer received invalid frame")
				}
			case "empty_header", "oversize_header", "truncated":
				frame := []byte{0, 0, 0, 0}
				if name == "oversize_header" {
					frame = []byte{0, 0, 64, 1}
				}
				if name == "truncated" {
					frame = []byte{0, 0, 0, 2, 1}
				}
				ch := make(chan error, 1)
				go func() { _, e := right.Write(frame); r.stream.Close(); ch <- e }()
				got, e := l.Read(ctx)
				if err := <-ch; err != nil || e == nil || got != nil {
					t.Fatal("invalid frame read", err, e)
				}
			case "read_cancel", "write_cancel", "parent_cancel":
				step, stop := context.WithCancel(t.Context())
				defer stop()
				ch := make(chan error, 1)
				probe.armed.Store(true)
				go func() {
					if name == "write_cancel" {
						ch <- l.Write(step, []byte("request"))
						return
					}
					_, err := l.Read(step)
					ch <- err
				}()
				select {
				case <-probe.entered:
				case <-ctx.Done():
					t.Fatal("I/O never started")
				}
				if name == "parent_cancel" {
					cancel()
				} else {
					stop()
				}
				select {
				case e := <-ch:
					if e == nil {
						t.Fatal("canceled exchange succeeded")
					}
				case <-time.After(2 * time.Second):
					t.Fatal("blocked I/O not interrupted")
				}
			case "closed":
				l.Close()
			}
			if l.Write(ctx, []byte("retry")) == nil {
				t.Fatal("retried failed stream")
			}
			if got, err := l.Read(ctx); err == nil || got != nil {
				t.Fatal("read after terminal failure")
			}
		})
	}
}

func TestCustodyStream(t *testing.T) {
	roots, serverCert, clientCert, _ := streamTestCertificates(t, time.Now().UTC().Truncate(time.Second))
	t.Run("separate_api", func(t *testing.T) {
		c, o := reflect.TypeOf((*CustodyStream)(nil)), reflect.TypeOf((*OperatorStream)(nil))
		if _, ok := c.MethodByName("ReserveRegistration"); ok || c.ConvertibleTo(o) || o.ConvertibleTo(c) || c.Elem().ConvertibleTo(o.Elem()) || o.Elem().ConvertibleTo(c.Elem()) {
			t.Fatal("custody and installer APIs overlap")
		}
	})
	for _, name := range []string{"round_trip", "operator_as_custody", "custody_as_operator", "wrong_pin", "oversize", "closed"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			protocol := CustodyALPN
			if name == "operator_as_custody" {
				protocol = OperatorALPN
			}
			server := &tls.Config{Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, NextProtos: []string{protocol}, SessionTicketsDisabled: true}
			client := &tls.Config{Certificates: []tls.Certificate{clientCert}, RootCAs: roots, ServerName: "installer.test", NextProtos: []string{protocol}, SessionTicketsDisabled: true}
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			left, right := tls.Client(a, client), tls.Server(b, server)
			serverPin, clientPin := sha256.Sum256(serverCert.Certificate[0]), sha256.Sum256(clientCert.Certificate[0])
			if name == "wrong_pin" {
				serverPin[0] ^= 1
			}
			if name == "custody_as_operator" {
				done := make(chan bool, 1)
				go func() { s, e := OpenOperatorStream(ctx, right, clientPin); done <- s == nil && e != nil; s.Close() }()
				s, e := OpenOperatorStream(ctx, left, serverPin)
				defer s.Close()
				if !<-done || s != nil || e == nil {
					t.Fatal("installer accepted custody connection")
				}
				return
			}
			type result struct {
				stream *CustodyStream
				err    error
			}
			opened := make(chan result, 1)
			go func() { s, e := OpenCustodyStream(ctx, right, clientPin); opened <- result{s, e} }()
			l, le := OpenCustodyStream(ctx, left, serverPin)
			r := <-opened
			defer l.Close()
			defer r.stream.Close()
			if name == "operator_as_custody" {
				if l != nil || le == nil || r.stream != nil || r.err == nil {
					t.Fatal("custodian accepted installer connection")
				}
				return
			}
			if name == "wrong_pin" {
				if l != nil || le == nil {
					t.Fatal("custody peer pin ignored")
				}
				return
			}
			if le != nil || r.err != nil {
				t.Fatal("custody handshake", le, r.err)
			}
			switch name {
			case "round_trip":
				send := func(sender, receiver *CustodyStream, data string) {
					done := make(chan error, 1)
					go func() { done <- sender.Write(ctx, []byte(data)) }()
					raw, err := receiver.Read(ctx)
					if e := <-done; e != nil || err != nil || string(raw) != data {
						t.Fatal("custody frame mismatch", e, err)
					}
				}
				send(l, r.stream, "custody request")
				send(r.stream, l, "custody reply")
				return
			case "closed":
				l.Close()
			case "oversize":
				if l.Write(ctx, make([]byte, operatorFrameLimit+1)) == nil {
					t.Fatal("oversized custody frame accepted")
				}
			}
			if l.Write(ctx, []byte("retry")) == nil {
				t.Fatal("terminal custody stream reused")
			}
		})
	}
}
