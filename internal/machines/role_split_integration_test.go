//go:build integration

package machines

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/rolesplittest"
	"github.com/shapehost/shapebox/migrations"
)

// runtimeMachinesDatabase is the fixture database under the SEC-07 role
// split: the owner role migrates and grants, and the returned pool logs in
// as the runtime role, which owns nothing.
func runtimeMachinesDatabase(t *testing.T) (*sql.DB, context.Context) {
	t.Helper()
	f := rolesplittest.New(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	t.Cleanup(cancel)
	if _, err := migrations.ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0); err != nil {
		t.Fatal(err)
	}
	if err := migrations.CheckRuntimeRole(ctx, f.Runtime, f.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	f.Runtime.SetMaxOpenConns(12)
	return f.Runtime, ctx
}

// TestAuditUnderRoleSplit runs the machines audit producers (lifecycle,
// administration, node-receipt completions, held-head rollback and the
// concurrent mix) with the control plane logged in as the runtime role
// (Q12, K8): every action and its event commit through the role that can
// only append to the audit chain.
func TestAuditUnderRoleSplit(t *testing.T) {
	machinesDatabase = runtimeMachinesDatabase
	defer func() { machinesDatabase = superuserMachinesDatabase }()
	for name, test := range map[string]func(*testing.T){
		"actorless administration and lifecycle": TestAuditActorlessAdministrationAndLifecycle,
		"delete of a stopped machine":            TestAuditDeleteOfStoppedMachine,
		"held head rolls back the action":        TestAuditHeadBusyRollsBackAction,
		"completion rolls back with its receipt": TestAuditCompletionRollsBackWithItsReceipt,
		"mixed producers concurrently":           TestAuditMixedProducersConcurrently,
	} {
		t.Run(name, test)
	}
}
