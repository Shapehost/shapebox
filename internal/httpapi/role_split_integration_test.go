//go:build integration

package httpapi

import (
	"context"
	"database/sql"
	"testing"

	"github.com/ccycv/agents-cloud/internal/rolesplittest"
	"github.com/ccycv/agents-cloud/migrations"
)

// httpRuntimeDatabase is httpDatabase under the SEC-07 role split: the
// owner role migrates and grants, and the returned pool logs in as the
// runtime role, which owns nothing.
func httpRuntimeDatabase(t *testing.T) (*sql.DB, context.Context) {
	t.Helper()
	f := rolesplittest.New(t)
	ctx := context.Background()
	if _, err := migrations.ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0); err != nil {
		t.Fatal(err)
	}
	if err := migrations.CheckRuntimeRole(ctx, f.Runtime, f.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	return f.Runtime, ctx
}

// TestAuthorizationMatrixUnderRoleSplit runs the whole browser and node
// route matrix, its fixture and every authorized call it makes, with the
// control plane logged in as the runtime role (Q12, K8): no handler needs a
// privilege the role split takes away, and the audited routes still append
// their events.
func TestAuthorizationMatrixUnderRoleSplit(t *testing.T) {
	authzDatabase = httpRuntimeDatabase
	defer func() { authzDatabase = httpDatabase }()
	TestAuthorizationMatrixEveryBrowserAndNodeRoute(t)
	TestNodeRevokeRouteRecordsAuditEvent(t)
}
