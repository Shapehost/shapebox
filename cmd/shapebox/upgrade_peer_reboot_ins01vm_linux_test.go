//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && ins01reboot && !ins01crash && !ins01rollback && !ins01fleet

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"regexp"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"github.com/shapehost/shapebox/migrations"
)

// TestINS01VMReboot uses a new private socket to the new boot's supervisor.
// No earlier dashboard session, challenge or coordinator socket is reused.
func TestINS01VMReboot(t *testing.T) {
	if os.Getenv("SB_INS01_ACTION") == "" {
		t.Skip("requires the isolated installed reboot guest")
	}
	serial, err := os.ReadFile("/sys/class/dmi/id/product_serial")
	vendor, e := os.ReadFile("/sys/class/dmi/id/sys_vendor")
	if err != nil || e != nil || string(vendor) != "QEMU\n" || !regexp.MustCompile("^install-[0-9a-f]{24}\n$").Match(serial) ||
		!ins01PeerProgram(ins01Installed, ins01LaunchAction) {
		t.Fatal("reboot-guest")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 310*time.Second)
	defer cancel()
	control, err := ins01ParentSocket(ctx, 3)
	if err != nil {
		t.Fatal("reboot-parent")
	}
	defer control.Close()
	var q serviceinstall.INS01RebootOrder
	if ins01Receive(control, &q) != nil {
		t.Fatal("reboot-order")
	}
	db, err := sql.Open("pgx", "postgresql:///sbins?host=%2Fvar%2Frun%2Fpostgresql&user=root&sslmode=disable&application_name=ins01vm_observer")
	if err != nil {
		t.Fatal("reboot-database")
	}
	defer db.Close()
	db.SetMaxOpenConns(3)
	if migrations.Version != 118 || migrations.CheckRuntimeRole(ctx, db, "root") != nil || migrations.Verify(ctx, db) != nil {
		t.Fatal("reboot-role")
	}
	floor, err := migrations.ReadSecurityFloor(ctx, db)
	if err != nil || floor.Floor != 0 {
		t.Fatal("reboot-floor")
	}
	schema, err := audit.SessionSchema(ctx, db)
	if err != nil {
		t.Fatal("reboot-schema")
	}
	raw, why := serviceinstall.INS01RecoverReboot(ctx, db, schema, q)
	if why != "" {
		t.Fatal(why)
	}
	receipt, ok := upgradegrant.ParseRebootRollbackReceipt(raw)
	if !ok || receipt.CheckpointSHA256 != q.Checkpoint || receipt.DecisionSHA256 != q.Decision || receipt.Binding.PlanSHA256 != q.Plan ||
		receipt.BootID != q.BootID || receipt.PreviousBootID != q.PreviousBootID {
		t.Fatal("reboot-result")
	}
	// Cross-check the ordinary maintenance store against the completed
	// recovery on this disposable database. Use the original grant's
	// fixture identities. No dashboard session survives into the test.
	var admin, node string
	if err := db.QueryRowContext(ctx, `
 SELECT admin_id,node_id FROM node_service_upgrades
 WHERE sequence=1 AND envelope_sha256=decode($1,'hex') AND install_receipt_sha256=decode($2,'hex')`,
		receipt.Binding.AuthorizationSHA256, receipt.Binding.FromReceiptSHA256).Scan(&admin, &node); err != nil {
		t.Fatal("reboot-plan-source")
	}
	plan, err := machines.NewStore(db).NodeMaintenancePlan(ctx, admin, node)
	health := plan.UpgradeQualification
	if err != nil || plan.NodeID != node || !plan.Upgrade.Allowed || !plan.Cordoned || !plan.RuntimeDrained ||
		health == nil || health.Sequence < receipt.HeartbeatSequence || health.Invocation != receipt.NodeInvocation ||
		health.ReceiptSHA256 != receipt.QualificationSHA256 || health.GenerationSHA256 != receipt.Evidence.ToGenerationSHA256 ||
		health.AcceptedAt.Before(receipt.RecoveredAt) || health.AcceptedAt.After(receipt.VerifiedAt) {
		t.Fatal("reboot-plan-evidence")
	}
	if ins01Send(control, json.RawMessage(raw)) != nil || ctx.Err() != nil {
		t.Fatal("reboot-delivery")
	}
	t.Log("verified restored qualification against the installed maintenance plan")
	t.Log("verified installed rollback on a different boot with accepted qualification")
}

func TestINS01PeerRebootVerdict(t *testing.T) {
	v := serviceinstall.INS01Interrupted{Plan: ins01Digest([]byte("plan")), Authorization: ins01Digest([]byte("auth")),
		Generation: ins01Digest([]byte("gen")), LastStage: ins01Digest([]byte("last")), Stage: "swapped", Signal: 9, Count: 7}
	r := ins01ParentResult{Interrupted: v, Review: ins01Digest([]byte("review")), Recovery: ins01TestRecovery(v)}
	if !r.valid() {
		t.Fatal("valid reboot checkpoint")
	}
	for _, bad := range []*ins01CrashResult{nil, {}, {Checkpoint: v.Plan}, {Checkpoint: v.LastStage}, {Checkpoint: "bad"}} {
		r.Recovery = bad
		if r.valid() {
			t.Fatal("missing or substituted checkpoint")
		}
	}
}
