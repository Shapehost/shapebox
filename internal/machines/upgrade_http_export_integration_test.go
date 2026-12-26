//go:build integration

package machines

import (
	"crypto/tls"
	"database/sql"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// UpgradeHTTPFixture exposes the signed issuer and enrolled node only to
// the external integration test so the HTTP handler can import machines.
type UpgradeHTTPFixture struct {
	DB         *sql.DB
	Evidence   UpgradeHeartbeatEvidence
	Request    upgradegrant.CoordinationRegistration
	Invocation string
	Heartbeat  func() time.Time

	NodeCA, NodeCAKey []byte
	NodeTLS           tls.Certificate
	HeartbeatBody     []byte
	Sequence          int64
}

func NewUpgradeHTTPFixture(t *testing.T, direction string) UpgradeHTTPFixture {
	t.Helper()
	f := upgradeSettlementWithValidity(t, 20*time.Minute)
	e, request, invocation, body := heartbeatSourceFixture(t, f, direction)
	return UpgradeHTTPFixture{
		DB: f.db, Evidence: e, Request: request, Invocation: invocation,
		Heartbeat: func() time.Time {
			t.Helper()
			f.postHeartbeat(t, body)
			return f.review.HeartbeatAt
		},
	}
}
