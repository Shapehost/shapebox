//go:build integration

package machines

import (
	"errors"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"strings"
	"testing"
	"time"
)

func TestPublicationNodeBoundsAcrossProjects(t *testing.T) {
	for _, lifetime := range []bool{false, true} {
		name := "pending"
		if lifetime {
			name = "lifetime"
		}
		t.Run(name, func(t *testing.T) {
			s, db, ctx, cert, first, backend := publicationFixture(t)
			if e := s.ConfigureQuota(ctx, "admin", "foreign-project", Quota{Pool: "lab", Machines: 20, VCPUs: 100, MemoryMiB: 100000, DiskMiB: 100000}); e != nil {
				t.Fatal(e)
			}
			if e := s.ConfigurePublicationQuota(ctx, "admin", "foreign-project", PublicationQuota{RemoteMiB: 2048, PendingLimit: 8}); e != nil {
				t.Fatal(e)
			}
			if _, _, e := s.Create(ctx, "foreign", "foreign-project", "other-source", first.TemplateID); e != nil {
				t.Fatal(e)
			}
			command, e := s.NextCommand(ctx, cert)
			if e != nil || command == nil {
				t.Fatal(e)
			}
			if _, e = s.AckCommand(ctx, cert, command.OperationID, command.SHA256()); e != nil {
				t.Fatal(e)
			}
			snapshotStopFixture(t, s, ctx, cert, command, "foreign", "foreign-project", true)
			other, _, e := s.CreateSnapshot(ctx, "foreign", "foreign-project", command.MachineID, "other-snapshot")
			if e != nil {
				t.Fatal(e)
			}
			manifest := hostruntime.SnapshotManifest{Version: 1, Command: other.Command, Consistency: "offline", Durability: "local_ready", Root: hostruntime.SnapshotDisk{Bytes: 128 << 20, SHA256: strings.Repeat("a", 64)}, Data: hostruntime.SnapshotDisk{Bytes: 128 << 20, SHA256: strings.Repeat("b", 64)}, CreatedAt: other.Command.IssuedAt.Add(time.Millisecond)}
			if _, _, e = s.CompleteSnapshot(ctx, cert, hostruntime.SnapshotResult{Version: 1, OperationID: other.CreateOperationID, CommandSHA256: other.Command.SHA256(), SnapshotID: other.ID, State: "ready", Manifest: &manifest, ManifestSHA256: manifest.SHA256()}); e != nil {
				t.Fatal(e)
			}
			if lifetime {
				historical, _, e := s.CreatePublication(ctx, "foreign", "foreign-project", other.ID, "seed", backend)
				if e != nil {
					t.Fatal(e)
				}
				if _, _, e = s.CancelPublication(ctx, "foreign", "foreign-project", historical.ID, "seed-cancel"); e != nil {
					t.Fatal(e)
				}
				// 1023 node-wide terminal identities, all in the other project and with
				// no active charge. Clone a valid immutable source specification.
				_, e = db.ExecContext(ctx, `WITH ops AS (
     INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state)
     SELECT md5('publication-bound-op-'||n),'foreign-project','snapshot.publish','bound-'||n,decode(repeat('a',64),'hex'),'{}'::jsonb FROM generate_series(1,1022) n RETURNING id
    ), cancels AS (
     INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state)
     SELECT md5('publication-bound-cancel-'||n),'foreign-project','snapshot.publish.cancel','bound-cancel-'||n,decode(repeat('a',64),'hex'),'{}'::jsonb FROM generate_series(1,1022) n RETURNING id
    ) INSERT INTO snapshot_publications(id,operation_id,project_id,snapshot_id,node_id,backend_id,backend_config_sha256,backend_scope,source_manifest_sha256,source_spec,remote_mib,staging_mib,state,created_at,canceled_at,cancel_operation_id)
     SELECT md5('publication-bound-id-'||n),md5('publication-bound-op-'||n),p.project_id,p.snapshot_id,p.node_id,p.backend_id,p.backend_config_sha256,p.backend_scope,p.source_manifest_sha256,p.source_spec,p.remote_mib,p.staging_mib,'canceled',p.created_at,p.canceled_at,md5('publication-bound-cancel-'||n)
     FROM snapshot_publications p CROSS JOIN generate_series(1,1022) n WHERE p.id=$1`, historical.ID)
				if e != nil {
					t.Fatal(e)
				}
			}
			type outcome struct {
				publication    SnapshotPublication
				err            error
				actor, project string
			}
			start := make(chan struct{})
			results := make(chan outcome, 2)
			for _, scope := range []struct{ actor, project, snapshot string }{{"operator", "project", first.ID}, {"foreign", "foreign-project", other.ID}} {
				go func(actor, project, snapshot string) {
					<-start
					p, _, err := s.CreatePublication(ctx, actor, project, snapshot, "race", backend)
					results <- outcome{p, err, actor, project}
				}(scope.actor, scope.project, scope.snapshot)
			}
			close(start)
			wins, denied := 0, 0
			var winner outcome
			for i := 0; i < 2; i++ {
				r := <-results
				if r.err == nil {
					wins++
					winner = r
				} else if errors.Is(r.err, ErrNoCapacity) {
					denied++
				} else {
					t.Fatal(r.err)
				}
			}
			if wins != 1 || denied != 1 {
				t.Fatalf("wins=%d denied=%d", wins, denied)
			}
			if _, _, e = s.CancelPublication(ctx, winner.actor, winner.project, winner.publication.ID, "winner-cancel"); e != nil {
				t.Fatal(e)
			}
			if lifetime {
				if _, _, e = s.CreatePublication(ctx, "operator", "project", first.ID, "after-cancel", backend); !errors.Is(e, ErrNoCapacity) {
					t.Fatalf("terminal history did not retain node bound: %v", e)
				}
				var count int
				if e = db.QueryRowContext(ctx, `SELECT count(*) FROM snapshot_publications WHERE node_id=$1`, first.NodeID).Scan(&count); e != nil || count != 1024 {
					t.Fatal(count, e)
				}
			} else if _, _, e = s.CreatePublication(ctx, "operator", "project", first.ID, "after-cancel", backend); e != nil {
				t.Fatal("pending slot not released", e)
			}
		})
	}
}
