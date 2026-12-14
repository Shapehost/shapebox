//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/qualificationtest"
)

func teardownStoreFixture(t *testing.T) (*Store, *sql.DB, context.Context, *x509.Certificate, Command, Template) {
	t.Helper()
	s, db, ctx, policy := admissionFixture(t)
	auditSigner(t, s)
	r := restartReceiptFixture(t)
	r.OperationID = strings.Repeat("c", 32)
	var manifest []byte
	if err := db.QueryRowContext(ctx, `SELECT manifest FROM node_artifact_policies WHERE id=$1`, policy).Scan(&manifest); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(manifest, r.HostGeneration.Artifacts); err != nil {
		t.Fatal(err)
	}
	r.HostGeneration.HelperSHA256 = r.HostGeneration.Artifacts.Helper
	raw, digest := sealRestartReceipt(t, &r)
	if !r.ValidQualificationEvidence() {
		t.Fatal("invalid qualification fixture")
	}
	requalify(t, ctx, db, "node-a", qualificationtest.Requalification{ID: r.OperationID, Generation: "$2", Receipt: "$3::jsonb", ReceiptSHA256: "$4", Args: []any{r.GenerationSHA256, string(raw), digest}})
	if _, err := db.ExecContext(ctx, `UPDATE nodes SET reported_generation=$1 WHERE id='node-a'`, r.GenerationSHA256); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO projects(id,name) VALUES($1,'Teardown')`, execProject); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'operator','operator')`, execProject); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfigureQuota(ctx, "admin", execProject, Quota{Pool: "lab", Machines: 2, VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096}); err != nil {
		t.Fatal(err)
	}
	template := admissionTemplate(t, s, ctx, policy)
	cert := deliveryCert(t, db, ctx, "node-a")
	return s, db, ctx, cert, execStoreMachine(t, s, ctx, cert, template, "initial"), template
}

func TestTeardownOwnerCandidates(t *testing.T) {
	s, db, ctx, cert, first, template := teardownStoreFixture(t)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	const other = "22222222222222222222222222222222"
	exec(`INSERT INTO projects(id,name) VALUES($1,'Other')`, other)
	exec(`INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'operator','operator')`, other)
	if err := s.ConfigureQuota(ctx, "admin", other, Quota{Pool: "lab", Machines: 2, VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096}); err != nil {
		t.Fatal(err)
	}
	m, _, err := s.Create(ctx, "operator", other, "peer", template.ID)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := s.NextCommand(ctx, cert)
	if err != nil || peer == nil || peer.MachineID != m.ID {
		t.Fatal(peer, err)
	}
	if _, err = s.AckCommand(ctx, cert, peer.OperationID, peer.SHA256()); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.ObserveRuntime(ctx, cert, runtimeReport(*peer, "running", true)); err != nil {
		t.Fatal(err)
	}
	remove := func(c Command, project string) {
		t.Helper()
		var requested StopRequest
		if project == execProject {
			var err error
			requested, _, err = s.Stop(ctx, "operator", project, c.MachineID, "stop")
			if err != nil {
				t.Fatal(err)
			}
		}
		prior := observeTeardownStop(t, ctx, s, db, cert, c)
		if requested.OperationID != "" {
			if _, _, err := s.CompleteStop(ctx, cert, StopResult{StopOperationID: requested.OperationID, CommandSHA256: c.SHA256(), Status: prior.Status}); err != nil {
				t.Fatal(err)
			}
		}
		d, _, err := s.Delete(ctx, "operator", project, c.MachineID, "delete-"+project)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.AuthorizeDelete(ctx, cert, c.OperationID, c.SHA256()); err != nil {
			t.Fatal(err)
		}
		if _, _, err = s.CompleteDelete(ctx, cert, deleteReceipt(c, d, prior)); err != nil {
			t.Fatal(err)
		}
	}
	deny := func(actor, node, hash string, want error) {
		t.Helper()
		got, err := s.teardownOwnerCandidates(ctx, actor, node, hash)
		if got != nil || !errors.Is(err, want) {
			t.Fatalf("owners %v, error %v, want %v", got, err, want)
		}
	}
	generation := first.NodeGeneration
	deny("operator", "unknown", "", ErrUnauthorized)
	remove(first, execProject)
	exec(`UPDATE node_capacities SET maintenance=true WHERE node_id='node-a'`)
	deny("admin", "node-a", generation, ErrConflict)
	remove(*peer, other)
	deny("operator", "node-a", generation, ErrUnauthorized)
	deny("admin", "node-a", strings.Repeat("0", 64), ErrConflict)
	want := []hostruntime.RecoveryOwnerClaim{
		{OwnerOperationID: first.OperationID, MachineID: first.MachineID, ProjectID: execProject},
		{OwnerOperationID: peer.OperationID, MachineID: peer.MachineID, ProjectID: other},
	}
	if want[1].OwnerOperationID < want[0].OwnerOperationID {
		want[0], want[1] = want[1], want[0]
	}
	for _, compacted := range []bool{false, true} {
		if compacted {
			// A current qualification on another generation cannot supply this history.
			requalify(t, ctx, db, "node-a", qualificationtest.Requalification{Generation: "repeat('b',64)"})
			compactQualificationForTest(t, ctx, db, strings.Repeat("c", 32), 72*time.Hour)
		}
		got, err := s.teardownOwnerCandidates(ctx, "admin", "node-a", generation)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("owners %v, want %v, error %v", got, want, err)
		}
	}
	exec(`UPDATE operations SET observed_state='{}' WHERE id=(SELECT operation_id FROM machine_deletions WHERE machine_id=$1)`, want[1].MachineID)
	deny("admin", "node-a", generation, ErrConflict)
	exec(`UPDATE operations o SET observed_state=d.runtime_receipt FROM machine_deletions d WHERE d.operation_id=o.id AND d.machine_id=$1`, want[1].MachineID)
	exec(`UPDATE node_capacities SET drain_only=true WHERE node_id='node-a'`)
	deny("admin", "node-a", generation, ErrConflict)
	exec(`UPDATE node_capacities SET drain_only=false,maintenance=false WHERE node_id='node-a'`)
	deny("admin", "node-a", generation, ErrConflict)
	exec(`UPDATE node_capacities SET maintenance=true WHERE node_id='node-a'`)
	exec(`UPDATE auth_users SET disabled_at=now() WHERE id='admin'`)
	deny("admin", "node-a", generation, ErrUnauthorized)
	exec(`UPDATE auth_users SET disabled_at=NULL WHERE id='admin'`)
	exec(`UPDATE machine_incarnations SET node_generation_sha256=repeat('0',64) WHERE machine_id=$1`, want[1].MachineID)
	deny("admin", "node-a", generation, ErrConflict)
	exec(`UPDATE machine_incarnations SET node_generation_sha256=$1 WHERE machine_id=$2`, generation, want[1].MachineID)
	exec(`DELETE FROM machine_reservations WHERE machine_id=$1`, want[1].MachineID)
	deny("admin", "node-a", generation, ErrConflict)
}

func observeTeardownStop(t *testing.T, ctx context.Context, s *Store, db *sql.DB, cert *x509.Certificate, c Command) RuntimeObservation {
	t.Helper()
	stopped := runtimeReport(c, "stopped", true)
	var started string
	if err := db.QueryRowContext(ctx, `SELECT report->'status'->>'started_at' FROM machine_runtime_observations WHERE operation_id=$1 AND report_key=$2`, c.OperationID, stopped.ReportKey).Scan(&started); err != nil {
		t.Fatal(err)
	}
	var err error
	stopped.Status.StartedAt, err = time.Parse(time.RFC3339Nano, started)
	if err != nil {
		t.Fatal(err)
	}
	stopped.ReportKey = strings.Repeat("4", 32)
	if _, _, err := s.ObserveRuntime(ctx, cert, stopped); err != nil {
		t.Fatal(err)
	}
	return stopped
}
