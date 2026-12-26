//go:build integration

package machines

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/shapehost/shapebox/internal/qualificationtest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/shapehost/shapebox/migrations"
)

// machinesDatabase builds the fixture database: a fresh migrated schema as
// the test superuser, or the SEC-07 role split's runtime role
// (TestAuditUnderRoleSplit).
var machinesDatabase = superuserMachinesDatabase

func superuserMachinesDatabase(t *testing.T) (*sql.DB, context.Context) {
	t.Helper()
	dsn := os.Getenv("SHAPEBOX_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("disposable PostgreSQL required")
	}
	cfg, e := pgx.ParseConfig(dsn)
	if e != nil {
		t.Fatal("invalid database configuration")
	}
	// The admin pool gets its own copy: RuntimeParams is a map, and the
	// fixture pool's search_path and application_name below must not reach
	// the admin pool's later connections.
	adminDB := stdlib.OpenDB(*cfg.Copy())
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	var random [12]byte
	if _, e = rand.Read(random[:]); e != nil {
		t.Fatal(e)
	}
	schema := "machines_test_" + hex.EncodeToString(random[:])
	if _, e = adminDB.ExecContext(ctx, "CREATE SCHEMA "+schema); e != nil {
		t.Fatal(e)
	}
	cfg.RuntimeParams["search_path"] = schema
	// Tags this fixture's backends. Advisory locks are database-wide, so a
	// test process sharing the database (another package, a mutation job)
	// can queue behind this fixture's transactions; the lock-wait observers
	// of the grant race tests (waitBlocked) must see only this fixture's
	// backends.
	cfg.RuntimeParams["application_name"] = schema
	db := stdlib.OpenDB(*cfg)
	db.SetMaxOpenConns(12)
	t.Cleanup(func() {
		db.Close()
		clean, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if _, e := adminDB.ExecContext(clean, "DROP SCHEMA "+schema+" CASCADE"); e != nil {
			t.Error(e)
		}
		adminDB.Close()
		cancel()
	})
	requireAdminUntagged(t, ctx, adminDB, schema)
	if e = migrations.Apply(ctx, db); e != nil {
		t.Fatal(e)
	}
	return db, ctx
}

func admissionFixture(t *testing.T) (*Store, *sql.DB, context.Context, string) {
	t.Helper()
	db, ctx := machinesDatabase(t)
	var e error
	for _, q := range []string{
		`INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('admin','admin@example.test','unused',true),('operator','operator@example.test','unused',false),('viewer','viewer@example.test','unused',false),('foreign','foreign@example.test','unused',false)`,
		`INSERT INTO projects(id,name) VALUES('project','Project'),('foreign-project','Other')`,
		`INSERT INTO project_memberships(project_id,user_id,role) VALUES('project','operator','operator'),('project','viewer','viewer'),('foreign-project','foreign','owner')`,
	} {
		if _, e = db.ExecContext(ctx, q); e != nil {
			t.Fatal(e)
		}
	}
	manifest := map[string]string{"architecture": "amd64", "helper": strings.Repeat("1", 64), "firecracker": strings.Repeat("2", 64), "jailer": strings.Repeat("3", 64), "kernel": strings.Repeat("4", 64), "rootfs": strings.Repeat("5", 64), "data_disk": strings.Repeat("6", 64)}
	raw, e := json.Marshal(manifest)
	if e != nil {
		t.Fatal(e)
	}
	policy := strings.Repeat("c", 32)
	if _, e = db.ExecContext(ctx, `INSERT INTO node_artifact_policies(id,issuer_user_id,request_key,pool,manifest,manifest_sha256) VALUES($1,'admin',repeat('c',32),'lab',$2,repeat('e',64))`, policy, string(raw)); e != nil {
		t.Fatal(e)
	}
	s := NewStore(db)
	addQualifiedNode(t, db, ctx, "node-a", strings.Repeat("a", 32), "aa", string(raw))
	if e = s.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 4, MemoryMiB: 1536, DiskMiB: 1536}); e != nil {
		t.Fatal(e)
	}
	if e = s.ConfigureQuota(ctx, "admin", "project", Quota{Pool: "lab", Machines: 20, VCPUs: 100, MemoryMiB: 100000, DiskMiB: 100000}); e != nil {
		t.Fatal(e)
	}
	return s, db, ctx, policy
}
func addQualifiedNode(t *testing.T, db *sql.DB, ctx context.Context, node, qid, fingerprint, manifest string) {
	t.Helper()
	if _, e := db.ExecContext(ctx, `INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after,last_sequence,last_heartbeat_at,capabilities,reported_generation,qualification_epoch) VALUES($1,'lab',$1,decode(repeat($2,32),'hex'),clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour',1,clock_timestamp(),'{}',repeat('d',64),1)`, node, fingerprint); e != nil {
		t.Fatal(e)
	}
	installFixtureQualification(t, db, ctx, node, qid, manifest)
}

func installFixtureQualification(t *testing.T, db *sql.DB, ctx context.Context, node, qid, manifest string) {
	t.Helper()
	if _, e := db.ExecContext(ctx, `INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256,receipt_sha256,receipt,accepted_at,valid_until) VALUES($1,$2,$1,1,repeat('d',64),repeat('e',64),jsonb_build_object('host_generation',jsonb_build_object('preflight_policy_sha256',repeat('f',64),'artifacts',$3::jsonb),'evidence',jsonb_build_object('storage',jsonb_build_object('mode','xfs_reflink_v1','probe_bytes',1048576,'clone_verified',true,'independent_writes',true,'reopened_verified',true,'root_image_cloned',true,'data_image_cloned',true,'source_images_unchanged',true))),clock_timestamp(),clock_timestamp()+interval '15 minutes')`, qid, node, manifest); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET qualification_id=$2,qualification_valid_until=clock_timestamp()+interval '15 minutes' WHERE id=$1`, node, qid); e != nil {
		t.Fatal(e)
	}
	var state string
	if e := db.QueryRowContext(ctx, `SELECT state FROM node_inventory WHERE id=$1`, node).Scan(&state); e != nil || state != "Ready" {
		t.Fatal("fixture is not Ready", state, e)
	}
}

// Prior admission fixtures used an unsupported 2-vCPU/320-MiB shape.
// Use qualified legacy resources; capacity thresholds below retain boundary intent.
func admissionTemplate(t *testing.T, s *Store, ctx context.Context, policy string, specs ...TemplateSpec) Template {
	t.Helper()
	spec := TemplateSpec{Name: "minimal", Pool: "lab", ArtifactPolicyID: policy, VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512}
	if len(specs) > 0 {
		spec = specs[0]
	}
	result, replayed, e := s.RegisterTemplate(ctx, "admin", strings.Repeat("1", 32), spec)
	if e != nil || replayed {
		t.Fatal(result, replayed, e)
	}
	return result
}
func assertAdmissionRows(t *testing.T, db *sql.DB, ctx context.Context, want int) {
	t.Helper()
	for _, table := range []string{"machines", "machine_reservations", "operations", "outbox_events"} {
		var n int
		if e := db.QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&n); e != nil {
			t.Fatal(table, e)
		}
		if n != want {
			t.Fatalf("%s rows=%d want=%d", table, n, want)
		}
	}
}
func TestAdmissionConcurrentCapacityAndAtomicOutbox(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	template := admissionTemplate(t, s, ctx, policy)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	machines := make(chan Machine, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			m, _, e := s.Create(ctx, "operator", "project", fmt.Sprintf("%032x", i+1), template.ID)
			if e == nil {
				machines <- m
			}
			errs <- e
		}(i)
	}
	wg.Wait()
	close(errs)
	close(machines)
	admitted := 0
	for e := range errs {
		if e == nil {
			admitted++
		} else if !errors.Is(e, ErrNoCapacity) {
			t.Fatal(e)
		}
	}
	if admitted != 2 {
		t.Fatal("capacity over/under-admission", admitted)
	}
	for m := range machines {
		if m.NodeID != "node-a" || m.OperationID == "" || m.AssignmentID == "" || m.Generation < 1 || m.AssignmentEpoch < 1 || m.NodeGenerationSHA256 != strings.Repeat("d", 64) || m.ObservedState != "pending" || m.DesiredState != "running" {
			t.Fatal("invalid admission binding", m)
		}
	}
	assertAdmissionRows(t, db, ctx, 2)
}
func TestAdmissionReplayConflictAndAuthorization(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	template := admissionTemplate(t, s, ctx, policy)
	key := strings.Repeat("2", 32)
	first, replayed, e := s.Create(ctx, "operator", "project", key, template.ID)
	if e != nil || replayed {
		t.Fatal(first, replayed, e)
	}
	replay, replayed, e := s.Create(ctx, "operator", "project", key, template.ID)
	if e != nil || !replayed || replay.ID != first.ID || replay.AssignmentID != first.AssignmentID || replay.OperationID != first.OperationID {
		t.Fatal("replay changed", replay, replayed, e)
	}
	other, _, e := s.RegisterTemplate(ctx, "admin", strings.Repeat("3", 32), TemplateSpec{Name: "other", Pool: "lab", ArtifactPolicyID: policy, VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512})
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.Create(ctx, "operator", "project", key, other.ID); !errors.Is(e, ErrConflict) {
		t.Fatal("changed request accepted", e)
	}
	for _, actor := range []string{"viewer", "foreign"} {
		if _, _, e = s.Create(ctx, actor, "project", strings.Repeat("4", 32), template.ID); !errors.Is(e, ErrUnauthorized) {
			t.Fatal(actor, e)
		}
	}
	if _, _, e = s.Create(ctx, "operator", "foreign-project", key, template.ID); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("cross-project request", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE auth_users SET disabled_at=clock_timestamp() WHERE id='operator'`); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.Create(ctx, "operator", "project", key, template.ID); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("disabled replay", e)
	}
	assertAdmissionRows(t, db, ctx, 1)
}
func TestAdmissionChargesOverheadAndSnapshotHeadroom(t *testing.T) {
	for _, dimension := range []string{"cpu", "memory", "disk"} {
		t.Run(dimension, func(t *testing.T) {
			s, db, ctx, policy := admissionFixture(t)
			template := admissionTemplate(t, s, ctx, policy)
			cap := Capacity{VCPUs: 10, MemoryMiB: 10000, DiskMiB: 10000}
			switch dimension {
			case "cpu":
				cap.VCPUs = 1
			case "memory":
				cap.MemoryMiB = 767
			case "disk":
				cap.DiskMiB = 767
			}
			if e := s.ConfigureCapacity(ctx, "admin", "node-a", cap); e != nil {
				t.Fatal(e)
			}
			expectedRows := 0
			if dimension == "cpu" {
				if _, _, e := s.Create(ctx, "operator", "project", strings.Repeat("9", 32), template.ID); e != nil {
					t.Fatal(e)
				}
				expectedRows = 1
			}
			if _, _, e := s.Create(ctx, "operator", "project", strings.Repeat("2", 32), template.ID); !errors.Is(e, ErrNoCapacity) {
				t.Fatal(dimension, e)
			}
			assertAdmissionRows(t, db, ctx, expectedRows)
		})
	}
}
func TestAdmissionProjectQuotaAcrossNodes(t *testing.T) {
	for _, dimension := range []string{"machines", "cpu", "memory", "disk"} {
		t.Run(dimension, func(t *testing.T) {
			s, db, ctx, policy := admissionFixture(t)
			template := admissionTemplate(t, s, ctx, policy)
			if e := s.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 2, MemoryMiB: 768, DiskMiB: 768}); e != nil {
				t.Fatal(e)
			}
			var manifest string
			if e := db.QueryRowContext(ctx, `SELECT manifest::text FROM node_artifact_policies WHERE id=$1`, policy).Scan(&manifest); e != nil {
				t.Fatal(e)
			}
			addQualifiedNode(t, db, ctx, "node-b", strings.Repeat("b", 32), "bb", manifest)
			if e := s.ConfigureCapacity(ctx, "admin", "node-b", Capacity{VCPUs: 4, MemoryMiB: 1536, DiskMiB: 1536}); e != nil {
				t.Fatal(e)
			}
			q := Quota{Pool: "lab", Machines: 10, VCPUs: 100, MemoryMiB: 100000, DiskMiB: 100000}
			switch dimension {
			case "machines":
				q.Machines = 1
			case "cpu":
				q.VCPUs = 1
			case "memory":
				q.MemoryMiB = 1535
			case "disk":
				q.DiskMiB = 1535
			}
			if e := s.ConfigureQuota(ctx, "admin", "project", q); e != nil {
				t.Fatal(e)
			}
			if _, _, e := s.Create(ctx, "operator", "project", strings.Repeat("2", 32), template.ID); e != nil {
				t.Fatal(e)
			}
			if _, _, e := s.Create(ctx, "operator", "project", strings.Repeat("3", 32), template.ID); !errors.Is(e, ErrQuotaExceeded) {
				t.Fatal(dimension, e)
			}
			assertAdmissionRows(t, db, ctx, 1)
		})
	}
}
func TestAdmissionRequiresCurrentPolicyAndNode(t *testing.T) {
	for _, kind := range []string{"wrong-pool", "artifact", "heartbeat", "qualification", "certificate", "revoked", "policy", "maintenance"} {
		t.Run(kind, func(t *testing.T) {
			s, db, ctx, policy := admissionFixture(t)
			template := admissionTemplate(t, s, ctx, policy)
			var query string
			switch kind {
			case "wrong-pool":
				query = `UPDATE nodes SET pool='other'`
			case "artifact":
				requalify(t, ctx, db, "node-a", qualificationtest.Requalification{Receipt: `jsonb_set(q.receipt,'{host_generation,artifacts,helper}',to_jsonb(repeat('0',64)))`})

			case "heartbeat":
				query = `UPDATE nodes SET last_heartbeat_at=clock_timestamp()-interval '3 minutes'`
			case "qualification":
				query = `UPDATE nodes SET qualification_valid_until=clock_timestamp()-interval '1 second'`
			case "certificate":
				query = `UPDATE nodes SET cert_not_after=clock_timestamp()-interval '1 second'`
			case "revoked":
				query = `UPDATE nodes SET state='Revoked',revoked_at=clock_timestamp()`
			case "policy":
				query = `UPDATE node_artifact_policies SET revoked_at=clock_timestamp()`
			case "maintenance":
				if e := s.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 4, MemoryMiB: 1536, DiskMiB: 1536, Maintenance: true}); e != nil {
					t.Fatal(e)
				}
			}
			if query != "" {
				if _, e := db.ExecContext(ctx, query); e != nil {
					t.Fatal(e)
				}
			}
			if _, _, e := s.Create(ctx, "operator", "project", strings.Repeat("2", 32), template.ID); e == nil {
				t.Fatal("admitted invalid node", kind)
			}
			assertAdmissionRows(t, db, ctx, 0)
		})
	}
}

func TestAdmissionConcurrentExactReplay(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	template := admissionTemplate(t, s, ctx, policy)
	type result struct {
		machine  Machine
		replayed bool
		err      error
	}
	results := make(chan result, 8)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m, r, e := s.Create(ctx, "operator", "project", strings.Repeat("2", 32), template.ID)
			results <- result{m, r, e}
		}()
	}
	wg.Wait()
	close(results)
	var id string
	created := 0
	for r := range results {
		if r.err != nil {
			t.Fatal(r.err)
		}
		if !r.replayed {
			created++
		}
		if id != "" && id != r.machine.ID {
			t.Fatal("same key created multiple machines")
		}
		id = r.machine.ID
	}
	if created != 1 {
		t.Fatal("wrong new admission count", created)
	}
	assertAdmissionRows(t, db, ctx, 1)
	list, e := s.List(ctx, "operator", "project")
	if e != nil || len(list) != 1 || list[0].ID != id {
		t.Fatal(list, e)
	}
	if _, e = s.List(ctx, "foreign", "project"); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("cross-project list", e)
	}
}
func TestAdmissionAdministrativeCapacityAndQuotaCannotUndercutClaims(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	template := admissionTemplate(t, s, ctx, policy)
	if _, _, e := s.Create(ctx, "operator", "project", strings.Repeat("2", 32), template.ID); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.Create(ctx, "operator", "project", strings.Repeat("8", 32), template.ID); e != nil {
		t.Fatal(e)
	}

	for _, cap := range []Capacity{{VCPUs: 1, MemoryMiB: 1536, DiskMiB: 1536}, {VCPUs: 4, MemoryMiB: 1535, DiskMiB: 1536}, {VCPUs: 4, MemoryMiB: 1536, DiskMiB: 1535}} {
		if e := s.ConfigureCapacity(ctx, "admin", "node-a", cap); !errors.Is(e, ErrConflict) {
			t.Fatal("capacity undercut reservation", e)
		}
	}
	if e := s.ConfigureQuota(ctx, "admin", "project", Quota{Pool: "lab", Machines: 10, VCPUs: 1, MemoryMiB: 10000, DiskMiB: 10000}); !errors.Is(e, ErrConflict) {
		t.Fatal("quota undercut reservation", e)
	}
	if e := s.ConfigureCapacity(ctx, "operator", "node-a", Capacity{VCPUs: 4, MemoryMiB: 1536, DiskMiB: 1536}); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("operator configured platform capacity", e)
	}
	if e := s.ConfigureQuota(ctx, "operator", "project", Quota{Pool: "lab", Machines: 10, VCPUs: 100, MemoryMiB: 10000, DiskMiB: 10000}); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("operator configured quota", e)
	}
	assertAdmissionRows(t, db, ctx, 2)
}
func TestAdmissionRaceWithCapacityLoweringKeepsReservationBound(t *testing.T) {
	for iteration := 0; iteration < 4; iteration++ {
		t.Run(fmt.Sprint(iteration), func(t *testing.T) {
			s, db, ctx, policy := admissionFixture(t)
			template := admissionTemplate(t, s, ctx, policy)
			gate := make(chan struct{})
			var wg sync.WaitGroup
			var createErr, configureErr error
			wg.Add(2)
			go func() {
				defer wg.Done()
				<-gate
				_, _, createErr = s.Create(ctx, "operator", "project", strings.Repeat("2", 32), template.ID)
			}()
			go func() {
				defer wg.Done()
				<-gate
				configureErr = s.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 1, MemoryMiB: 767, DiskMiB: 767})
			}()
			close(gate)
			wg.Wait()
			if createErr != nil && !errors.Is(createErr, ErrNoCapacity) {
				t.Fatal(createErr)
			}
			if configureErr != nil && !errors.Is(configureErr, ErrConflict) {
				t.Fatal(configureErr)
			}
			if createErr != nil && configureErr != nil {
				t.Fatal("neither serialized operation succeeded", createErr, configureErr)
			}
			var safe bool
			if e := db.QueryRowContext(ctx, `SELECT c.vcpus>=COALESCE(sum(r.vcpus),0) AND c.memory_mib>=COALESCE(sum(r.memory_mib),0) AND c.disk_mib>=COALESCE(sum(r.disk_mib),0) FROM node_capacities c LEFT JOIN machine_reservations r ON r.node_id=c.node_id AND r.released_at IS NULL WHERE c.node_id='node-a' GROUP BY c.node_id,c.vcpus,c.memory_mib,c.disk_mib`).Scan(&safe); e != nil || !safe {
				t.Fatal("capacity race overcommitted", safe, e)
			}
			want := 0
			if createErr == nil {
				want = 1
			}
			assertAdmissionRows(t, db, ctx, want)
		})
	}
}
func TestAdmissionWaitsForPolicyRevocationCommit(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	template := admissionTemplate(t, s, ctx, policy)
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(ctx, `UPDATE node_artifact_policies SET revoked_at=clock_timestamp() WHERE id=$1`, policy); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() {
		_, _, e := s.Create(ctx, "operator", "project", strings.Repeat("2", 32), template.ID)
		done <- e
	}()
	select {
	case e := <-done:
		t.Fatal("admission bypassed uncommitted policy lock", e)
	case <-time.After(40 * time.Millisecond):
	}
	if e = tx.Commit(); e != nil {
		t.Fatal(e)
	}
	if e = <-done; e == nil {
		t.Fatal("admitted after policy revocation")
	}
	assertAdmissionRows(t, db, ctx, 0)
}

func TestAdmissionConcurrentProjectsShareNodeBudget(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	template := admissionTemplate(t, s, ctx, policy)
	if _, e := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES('foreign-project','operator','operator')`); e != nil {
		t.Fatal(e)
	}
	if e := s.ConfigureQuota(ctx, "admin", "foreign-project", Quota{Pool: "lab", Machines: 20, VCPUs: 100, MemoryMiB: 100000, DiskMiB: 100000}); e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			project := "project"
			if i%2 == 1 {
				project = "foreign-project"
			}
			_, _, e := s.Create(ctx, "operator", project, fmt.Sprintf("%032x", i+1), template.ID)
			errs <- e
		}(i)
	}
	wg.Wait()
	close(errs)
	admitted := 0
	for e := range errs {
		if e == nil {
			admitted++
		} else if !errors.Is(e, ErrNoCapacity) {
			t.Fatal(e)
		}
	}
	if admitted != 2 {
		t.Fatal("cross-project node over/under-admission", admitted)
	}
	assertAdmissionRows(t, db, ctx, 2)
}
func TestAdmissionRollsBackReservationOnOutboxFailure(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	template := admissionTemplate(t, s, ctx, policy)
	if _, e := db.ExecContext(ctx, `ALTER TABLE outbox_events ADD CONSTRAINT injected_failure CHECK(false) NOT VALID`); e != nil {
		t.Fatal(e)
	}
	key := strings.Repeat("2", 32)
	if _, _, e := s.Create(ctx, "operator", "project", key, template.ID); e == nil {
		t.Fatal("injected outbox failure was ignored")
	}
	assertAdmissionRows(t, db, ctx, 0)
	if _, e := db.ExecContext(ctx, `ALTER TABLE outbox_events DROP CONSTRAINT injected_failure`); e != nil {
		t.Fatal(e)
	}
	if _, replayed, e := s.Create(ctx, "operator", "project", key, template.ID); e != nil || replayed {
		t.Fatal("rolled back request was retained", replayed, e)
	}
	assertAdmissionRows(t, db, ctx, 1)
}
func TestAdmissionTemplateReservesPositiveHeadroom(t *testing.T) {
	s, _, ctx, policy := admissionFixture(t)
	base := TemplateSpec{Name: "minimal", Pool: "lab", ArtifactPolicyID: policy, VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512}
	for i, kind := range []string{"overhead", "snapshot", "overflow", "role"} {
		spec := base
		actor := "admin"
		switch kind {
		case "overhead":
			spec.OverheadMiB = 0
		case "snapshot":
			spec.SnapshotMiB = 0
		case "overflow":
			spec.MemoryMiB = 1 << 62
		case "role":
			actor = "operator"
		}
		_, _, e := s.RegisterTemplate(ctx, actor, fmt.Sprintf("%032x", i+1), spec)
		expected := ErrInvalid
		if kind == "role" {
			expected = ErrUnauthorized
		}
		if !errors.Is(e, expected) {
			t.Fatal(kind, e)
		}
	}
}

func TestAdmissionRequiresProjectPoolPermission(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	template := admissionTemplate(t, s, ctx, policy)
	if e := s.ConfigureQuota(ctx, "admin", "project", Quota{Pool: "other", Machines: 20, VCPUs: 100, MemoryMiB: 100000, DiskMiB: 100000}); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.Create(ctx, "operator", "project", strings.Repeat("2", 32), template.ID); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("template outside project pool admitted", e)
	}
	assertAdmissionRows(t, db, ctx, 0)
	if e := s.ConfigureQuota(ctx, "admin", "project", Quota{Pool: "lab", Machines: 20, VCPUs: 100, MemoryMiB: 100000, DiskMiB: 100000}); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.Create(ctx, "operator", "project", strings.Repeat("2", 32), template.ID); e != nil {
		t.Fatal(e)
	}
	if e := s.ConfigureQuota(ctx, "admin", "project", Quota{Pool: "other", Machines: 20, VCPUs: 100, MemoryMiB: 100000, DiskMiB: 100000}); !errors.Is(e, ErrConflict) {
		t.Fatal("pool permission changed beneath active reservation", e)
	}
	assertAdmissionRows(t, db, ctx, 1)
}

// requireAdminUntagged fails when a connection the admin pool dials now
// carries the fixture pool's search_path or application_name. stdlib.OpenDB
// keeps the ConnConfig's RuntimeParams map and dials lazily, so a fixture
// configuration that is not its own Copy leaks into later admin connections.
// The admin pool has dialed at most one connection so far, so the second
// checkout is dialed here, after the fixture's parameters were set.
func requireAdminUntagged(t *testing.T, ctx context.Context, admin *sql.DB, schema string) {
	t.Helper()
	held, err := admin.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	fresh, err := admin.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	var application, searchPath string
	if err = fresh.QueryRowContext(ctx, `SELECT current_setting('application_name'), current_setting('search_path')`).Scan(&application, &searchPath); err != nil {
		t.Fatal(err)
	}
	if application == schema || searchPath == schema {
		t.Fatalf("admin pool carries the fixture pool's parameters: application_name=%q search_path=%q", application, searchPath)
	}
}
