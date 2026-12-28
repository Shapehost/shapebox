package userclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Enroll distinct ephemeral identities for each exchange role. Each link
// gets its own test authority and dedicated application protocol.
func exchangeTLS(t *testing.T, host, protocol string) (*tls.Config, *tls.Config) {
	t.Helper()
	now := time.Now()
	_, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Exchange test authority"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	raw, err := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	issue := func(serial int64, name string, usage x509.ExtKeyUsage) tls.Certificate {
		t.Helper()
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(serial), DNSNames: []string{name}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, ca, pub, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	remote := issue(2, host, x509.ExtKeyUsageServerAuth)
	operator := issue(3, "operator.test", x509.ExtKeyUsageClientAuth)
	client := &tls.Config{
		Certificates: []tls.Certificate{operator}, RootCAs: pool, ServerName: host,
		NextProtos: []string{protocol}, MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true,
	}
	server := &tls.Config{
		Certificates: []tls.Certificate{remote}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert,
		NextProtos: []string{protocol}, MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true,
	}
	return client, server
}

func exchangeStreams(t *testing.T, ctx context.Context) (*upgradegrant.OperatorStream, *upgradegrant.OperatorStream) {
	t.Helper()
	clientTLS, serverTLS := exchangeTLS(t, "installer.test", upgradegrant.OperatorALPN)
	left, right := net.Pipe()
	t.Cleanup(func() { left.Close(); right.Close() })
	client := tls.Client(left, clientTLS)
	server := tls.Server(right, serverTLS)
	type opened struct {
		stream *upgradegrant.OperatorStream
		err    error
	}
	peer := make(chan opened, 1)
	go func() {
		stream, err := upgradegrant.OpenOperatorStream(ctx, server, sha256.Sum256(clientTLS.Certificates[0].Certificate[0]))
		peer <- opened{stream, err}
	}()
	stream, err := upgradegrant.OpenOperatorStream(ctx, client, sha256.Sum256(serverTLS.Certificates[0].Certificate[0]))
	other := <-peer
	if err != nil || other.err != nil {
		t.Fatal("mutual TLS handshake", err, other.err)
	}
	t.Cleanup(func() { stream.Close(); other.stream.Close() })
	return stream, other.stream
}

func TestUpgradeOperatorExchange(t *testing.T) {
	for _, name := range []string{"forward", "rollback", "retention_failure", "review_mismatch"} {
		t.Run(name, func(t *testing.T) {
			runUpgradeOperatorExchange(t, name, nil)
		})
	}
}

type prepareExchangeRetention func(context.Context, upgradegrant.RollbackHeartbeatRegistration) (func(context.Context, upgradegrant.RollbackHeartbeatConfirmation) error, error)

func runUpgradeOperatorExchange(t *testing.T, name string, prepare prepareExchangeRetention) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	ex := newOperatorExchange(t, ctx, name)
	client, request, reviewed, poll := ex.client, ex.request, ex.reviewed, ex.poll
	registrations, polls, sessions := ex.registrations, ex.polls, ex.sessions
	var retain func(context.Context, upgradegrant.RollbackHeartbeatConfirmation) error
	if prepare != nil {
		var err error
		retain, err = prepare(ctx, *reviewed.Rollback)
		if err != nil || retain == nil {
			t.Fatal("failed to prepare operator custody", err)
		}
	}
	operator, installer := exchangeStreams(t, ctx)
	done := make(chan exchangeOutcome, 1)
	go func() { done <- ex.install(ctx, installer) }()
	var retained upgradegrant.RollbackHeartbeatConfirmation
	reads, writes := 0, 0
	err := client.ServeUpgradeOperator(ctx, operator, reviewed, func(context.Context) (string, error) {
		reads++
		return poll.Invocation, nil
	}, func(step context.Context, c upgradegrant.RollbackHeartbeatConfirmation) error {
		writes++
		if retain != nil {
			if err := retain(step, c); err != nil {
				return err
			}
		} else if name == "retention_failure" {
			return errors.New("retention unavailable")
		}
		retained = c
		return nil
	})
	got := <-done
	if ctx.Err() != nil {
		t.Fatal("exchange timed out")
	}
	if name == "review_mismatch" {
		if err == nil || got.err == nil || got.armed || registrations.Load() != 0 || polls.Load() != 0 || writes != 0 {
			t.Fatal("operator accepted mismatched pins")
		}
		return
	}
	if !got.armed || registrations.Load() != 1 || polls.Load() != 1 || sessions.Load() < 4 {
		t.Fatal("missing authenticated registration or consumption", err, got.err)
	}
	if name == "retention_failure" {
		if err == nil || got.err == nil || got.result != (upgradegrant.CoordinationResult{}) || writes != 1 {
			t.Fatal("released unretained confirmation")
		}
		return
	}
	if err != nil || got.err != nil || got.result.ID == poll.ID {
		t.Fatal("exchange failed or exposed issuer handle", err, got.err)
	}
	if name == "forward" {
		if got.result.Forward == nil || !got.result.Forward.Matches(request.Forward.HeartbeatAttempt) || got.result.Rollback != nil || writes != 0 || reads != 0 {
			t.Fatal("wrong forward confirmation")
		}
	} else if got.result.Rollback == nil || got.result.Forward != nil || !retained.Matches(*request.Rollback, poll.Invocation) || *got.result.Rollback != retained || reads < 3 || writes != 1 {
		t.Fatal("missing independent retained rollback confirmation")
	}
}

type operatorExchange struct {
	client                         *Client
	request, reviewed              upgradegrant.CoordinationRegistration
	poll                           upgradegrant.CoordinationPoll
	registrations, polls, sessions *atomic.Int32
}

func newOperatorExchange(t *testing.T, ctx context.Context, name string) operatorExchange {
	t.Helper()
	f := coordinatorFixture()
	rollback := upgradegrant.RollbackHeartbeatRegistration{
		Node: f.Node, Certificate: f.Certificate, Expires: f.Expires, Sequence: f.Sequence, Generation: f.Generation, SourceGeneration: f.SourceGeneration,
		Binding:          upgradegrant.ReplayBinding{FromReceiptSHA256: strings.Repeat("7", 64), PlanSHA256: f.Pending.Plan, AuthorizationSHA256: f.Pending.Authorization},
		IssuerHeadSHA256: strings.Repeat("8", 64), RollbackIntentSHA256: strings.Repeat("9", 64), Intent: f.Intent, RollbackIntent: f.Intent.Add(time.Second),
	}
	forwardPin, rollbackPin := f, rollback
	request := upgradegrant.CoordinationRegistration{Forward: &f}
	reviewed := upgradegrant.CoordinationRegistration{Forward: &forwardPin}
	id := strings.Repeat("b", 32)
	poll := upgradegrant.CoordinationPoll{ID: id}
	if name != "forward" {
		request = upgradegrant.CoordinationRegistration{Rollback: &rollback}
		reviewed = upgradegrant.CoordinationRegistration{Rollback: &rollbackPin}
		poll.Invocation = strings.Repeat("c", 32)
	}
	if name == "review_mismatch" {
		rollbackPin.Sequence++
	}
	var registrations, polls, sessions atomic.Int32
	path := "/v1/nodes/" + f.Node + "/upgrade-heartbeat/"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && r.RequestURI == "/v1/login" {
			loginResponse(w)
			return
		}
		if cookie, err := r.Cookie("shapebox-dev"); err != nil || cookie.Value != "secret-cookie" {
			t.Error("missing administrator session")
			w.WriteHeader(401)
			return
		}
		if r.Method == "GET" && r.RequestURI == "/v1/session" {
			sessions.Add(1)
			json.NewEncoder(w).Encode(map[string]any{"user": map[string]any{"id": "user1", "platform_admin": true}, "csrf": "secret-csrf", "expires_at": time.Now().Add(time.Hour)})
			return
		}
		if r.Method != "POST" || r.Header.Get("Origin") != "http://"+r.Host || r.Header.Get("X-CSRF-Token") != "secret-csrf" {
			t.Error("missing administrator authority")
			w.WriteHeader(403)
			return
		}
		var expected any
		result := upgradegrant.CoordinationResult{ID: id}
		switch r.RequestURI {
		case path + "register":
			registrations.Add(1)
			expected = reviewed
		case path + "confirm":
			polls.Add(1)
			expected = poll
			if name == "forward" {
				result.Forward = &upgradegrant.HeartbeatConfirmation{Attempt: f.HeartbeatAttempt, AcceptedAt: time.Now().UTC()}
			} else {
				result.Rollback = &upgradegrant.RollbackHeartbeatConfirmation{Registration: rollback, Invocation: poll.Invocation, AcceptedAt: time.Now().UTC()}
			}
		default:
			t.Error("unexpected endpoint")
			w.WriteHeader(404)
			return
		}
		body, err := io.ReadAll(r.Body)
		want, e := json.Marshal(expected)
		if err != nil || e != nil || !bytes.Equal(body, want) {
			t.Error("changed control-plane request")
			w.WriteHeader(400)
			return
		}
		raw, err := json.Marshal(result)
		if err != nil {
			t.Error(err)
			return
		}
		w.Write(raw)
	}))
	t.Cleanup(server.Close)
	client := openTest(t, server.URL, privateDir(t))
	if err := client.Login(ctx, "a@example.test", "password"); err != nil {
		t.Fatal(err)
	}
	return operatorExchange{client, request, reviewed, poll, &registrations, &polls, &sessions}
}

type exchangeOutcome struct {
	armed  bool
	result upgradegrant.CoordinationResult
	err    error
}

func (ex operatorExchange) install(ctx context.Context, installer *upgradegrant.OperatorStream) exchangeOutcome {
	defer installer.Close()
	attempt, err := upgradegrant.ArmOperator(ctx, installer, ex.request)
	if err != nil {
		return exchangeOutcome{err: err}
	}
	defer attempt.Close()
	got, err := attempt.Confirm(ctx, ex.poll.Invocation)
	return exchangeOutcome{true, got, err}
}
