package nodeclient

import (
	"context"
	"errors"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/nodepki"
)

// Exercise the transport and in-memory stop independently of the Linux
// journal. TestVerifiedRevocationStopsAndPersists covers durable restart.
func TestConcurrentVerifiedRevocationStopsIdentityTraffic(t *testing.T) {
	cp := newRevocationCP(t)
	roots, err := os.ReadFile(cp.cfg.ServerCAFile)
	if err != nil {
		t.Fatal(err)
	}
	key, csr, err := nodepki.GenerateKeyCSR()
	if err != nil {
		t.Fatal(err)
	}
	c := &Client{cfg: cp.cfg, rootPEM: roots}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var id issuedIdentity
	if err := c.post(ctx, "/v1/node-enrollments/redeem", map[string]string{"csr_pem": string(csr)}, &id, false); err != nil {
		t.Fatal(err)
	}
	c.state = state{NodeID: id.NodeID, CertificatePEM: []byte(id.CertificatePEM), KeyPEM: key, Sequence: 7}

	// Both calls must have passed the local guard before either reply arrives.
	arrived := make(chan struct{}, 2)
	release := make(chan struct{})
	cp.set(func(w http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		select {
		case <-release:
			answerWith(http.StatusForbidden, revokedBody)(w, r)
		case <-ctx.Done():
		}
	})
	post := func(ctx context.Context) error {
		return c.post(ctx, "/v1/nodes/heartbeat", map[string]int{"sequence": 7}, nil, true)
	}
	done := make(chan error, 3)
	for range 2 {
		go func() { done <- post(ctx) }()
	}
	for range 2 {
		select {
		case <-arrived:
		case err := <-done:
			t.Fatal("request ended before mTLS barrier", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	close(release)
	check := func(err error) {
		t.Helper()
		if !errors.Is(err, ErrNodeRevoked) || Retryable(err) || HeartbeatAccepted(err) {
			t.Fatalf("expected terminal revocation, got %v", err)
		}
	}
	check(<-done)
	check(<-done)
	for _, call := range []func(context.Context) error{c.Heartbeat, c.Rotate, post} {
		go func() { done <- call(ctx) }()
	}
	for range 3 {
		check(<-done)
	}
	if !c.Revoked() || c.state.Sequence != 7 || c.state.Pending != nil || cp.requests.Load() != 2 {
		t.Fatal("revoked client continued identity traffic or changed identity state")
	}
}
