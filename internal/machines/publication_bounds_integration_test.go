//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func twoPublicationSources(t *testing.T) (*Store, *sql.DB, context.Context, *x509.Certificate, Snapshot, Snapshot, PublicationBackend) {
	t.Helper()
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
	return s, db, ctx, cert, first, other, backend
}

type publicationContender struct{ actor, project, snapshot, key string }
type publicationOutcome struct {
	publicationContender
	publication SnapshotPublication
	replay      bool
	err         error
}

func racePublicationRequests(t *testing.T, s *Store, ctx context.Context, backend PublicationBackend, a, b publicationContender) (publicationOutcome, publicationOutcome) {
	t.Helper()
	start := make(chan struct{})
	results := make(chan publicationOutcome, 2)
	for _, req := range []publicationContender{a, b} {
		go func() {
			<-start
			p, replay, err := s.CreatePublication(ctx, req.actor, req.project, req.snapshot, req.key, backend)
			results <- publicationOutcome{req, p, replay, err}
		}()
	}
	close(start)
	winner, denied := <-results, <-results
	if winner.err != nil {
		winner, denied = denied, winner
	}
	if winner.err != nil || winner.replay || winner.publication.ID == "" ||
		!errors.Is(denied.err, ErrNoCapacity) || denied.replay || denied.publication.ID != "" {
		t.Fatalf("expected one admission and one refusal: %v, %v", winner.err, denied.err)
	}

	return winner, denied
}

func TestPublicationRepeatedContention(t *testing.T) {
	s, db, ctx, cert, first, other, backend := twoPublicationSources(t)
	a := publicationContender{"operator", "project", first.ID, "initial"}
	b := publicationContender{"foreign", "foreign-project", other.ID, "initial"}
	// Only the winner advances to a new key. The denied caller keeps
	// the same request until admitted, even across consecutive losses.
	const rounds = 64
	wins := map[string]int{}
	longest, streak := 0, 0
	last := ""
	for i := 0; i < rounds; i++ {
		winner, denied := racePublicationRequests(t, s, ctx, backend, a, b)
		wins[winner.project]++
		if denied.project != last {
			streak = 0
		}
		last = denied.project
		streak++
		longest = max(longest, streak)
		if _, replay, err := s.CancelPublication(ctx, winner.actor, winner.project, winner.publication.ID, fmt.Sprintf("cancel-%d", i)); err != nil || replay {
			t.Fatal(i, replay, err)
		}
		a, b = denied.publicationContender, winner.publicationContender
		b.key = fmt.Sprintf("new-%d", i)
	}
	// No queue promises a particular winner. Require progress for the
	// final waiting request once competing submissions stop.
	p, replay, err := s.CreatePublication(ctx, a.actor, a.project, a.snapshot, a.key, backend)
	if err != nil || replay || p.ProjectID != a.project || p.SnapshotID != a.snapshot {
		t.Fatal("final admission", replay, err)
	}
	c, err := s.NextPublication(ctx, cert, backend)
	if err != nil || c == nil || c.PublicationID != p.ID {
		t.Fatal("final dispatch", err)
	}
	var total, charged, refs int
	var ownsHolds bool
	err = db.QueryRowContext(ctx, `SELECT count(*),
    count(*) FILTER (WHERE staging_released_at IS NULL OR remote_released_at IS NULL),
    (SELECT count(*) FROM snapshot_transfer_references WHERE released_at IS NULL),
    EXISTS(SELECT 1 FROM snapshot_publication_reservations r
        JOIN snapshot_transfer_references f USING (publication_id)
        WHERE r.publication_id=$1 AND r.project_id=$2 AND f.project_id=$2 AND f.snapshot_id=$3
        AND r.staging_released_at IS NULL AND r.remote_released_at IS NULL AND f.released_at IS NULL)
    FROM snapshot_publication_reservations`, p.ID, a.project, a.snapshot).Scan(&total, &charged, &refs, &ownsHolds)
	if err != nil || total != rounds+1 || charged != 1 || refs != 1 || !ownsHolds {
		t.Fatalf("reservations=%d charged=%d references=%d final publication owns holds=%t err=%v", total, charged, refs, ownsHolds, err)
	}
	t.Logf("wins=%v longest consecutive refusals=%d", wins, longest)
}

func TestPublicationContentionAfterLostReleaseReply(t *testing.T) {
	s, db, ctx, cert, first, other, backend := twoPublicationSources(t)
	admitted := map[string]publicationContender{}
	checkHolds := func(active string) {
		t.Helper()
		// Every verified export keeps its remote charge. Only the current
		// export may still own the staging slot and source reference.
		rows, err := db.QueryContext(ctx, `SELECT r.publication_id,r.project_id,f.snapshot_id,
			r.remote_mib,r.staging_mib,r.remote_released_at IS NULL,
			r.staging_released_at IS NULL,f.released_at IS NULL
			FROM snapshot_publication_reservations r FULL JOIN snapshot_transfer_references f
			USING (publication_id,project_id,node_id)`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		seen := map[string]bool{}
		for rows.Next() {
			var id, project, snapshot string
			var remote, staging int64
			var charged, held, referenced bool
			if err := rows.Scan(&id, &project, &snapshot, &remote, &staging, &charged, &held, &referenced); err != nil {
				t.Fatal(err)
			}
			want, ok := admitted[id]
			if !ok || seen[id] || project != want.project || snapshot != want.snapshot ||
				remote != 256 || staging != PublicationStagingMiB || !charged || held != (id == active) || referenced != held {
				t.Fatalf("unexpected accounting for %s: remote=%d staging=%d charged=%t held=%t referenced=%t", id, remote, staging, charged, held, referenced)
			}
			seen[id] = true
		}
		if err := rows.Err(); err != nil || len(seen) != len(admitted) {
			t.Fatalf("accounted for %d of %d publications: %v", len(seen), len(admitted), err)
		}
	}
	verify := func(id string) hostruntime.ExportStatus {
		t.Helper()
		c, err := s.NextPublication(ctx, cert, backend)
		if err != nil || c == nil || c.PublicationID != id {
			t.Fatal("dispatch", id, err)
		}
		v, replay, err := s.CompletePublication(ctx, cert, PublicationResult{Command: *c, ManifestSHA256: strings.Repeat("e", 64)})
		if err != nil || replay || v.State != "verified" || !v.ValidFor(*c) {
			t.Fatal("verification", id, replay, err)
		}
		return hostruntime.ExportStatus{Version: 1, Command: *c, CommandSHA256: c.SHA256(), State: "released", Decision: &v.Decision}
	}
	for i := 0; i < 3; i++ {
		key := fmt.Sprintf("race-%d", i)
		winner, denied := racePublicationRequests(t, s, ctx, backend,
			publicationContender{"operator", "project", first.ID, key},
			publicationContender{"foreign", "foreign-project", other.ID, key})
		admitted[winner.publication.ID] = winner.publicationContender
		release := verify(winner.publication.ID)
		retry := func() (SnapshotPublication, bool, error) {
			return s.CreatePublication(ctx, denied.actor, denied.project, denied.snapshot, denied.key, backend)
		}
		if p, replay, err := retry(); !errors.Is(err, ErrNoCapacity) || replay || p.ID != "" {
			t.Fatal("verification freed the slot early", i, replay, err)
		}
		checkHolds(winner.publication.ID)
		// Discard the committed reply. The waiting caller acquires the slot
		// before the node retries its old release against the reopened store.
		if _, replay, err := s.CompletePublicationRelease(ctx, cert, release); err != nil || replay {
			t.Fatal("first release", i, replay, err)
		}
		s = NewStoreWithSigner(db, s.signer)
		p, replay, err := retry()
		if err != nil || replay || p.ID == "" || p.ProjectID != denied.project || p.SnapshotID != denied.snapshot {
			t.Fatal("waiting caller did not progress", i, replay, err)
		}
		admitted[p.ID] = denied.publicationContender
		checkHolds(p.ID)
		old, replay, err := s.CompletePublicationRelease(ctx, cert, release)
		if err != nil || !replay || old.State != "released" || !old.ValidFor(release.Command) {
			t.Fatal("lost release replay", i, replay, err)
		}
		checkHolds(p.ID)
		next := verify(p.ID)
		if v, replay, err := s.CompletePublicationRelease(ctx, cert, next); err != nil || replay || v.State != "released" || !v.ValidFor(next.Command) {
			t.Fatal("waiting caller release", i, replay, err)
		}
		checkHolds("")
	}
}

func TestPublicationNodeBoundsAcrossProjects(t *testing.T) {
	for _, name := range []string{"pending", "verified", "lifetime"} {
		lifetime := name == "lifetime"
		t.Run(name, func(t *testing.T) {
			s, db, ctx, cert, first, other, backend := twoPublicationSources(t)
			var e error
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
			winner, denied := racePublicationRequests(t, s, ctx, backend, publicationContender{"operator", "project", first.ID, "race"}, publicationContender{"foreign", "foreign-project", other.ID, "race"})
			t.Logf("winner=%s denied=%s", winner.project, denied.project)
			// Retry the actual losing request with its original project, source
			// and key, regardless of which transaction acquired the node lock.
			retry := func() (SnapshotPublication, bool, error) {
				return s.CreatePublication(ctx, denied.actor, denied.project, denied.snapshot, "race", backend)
			}
			checkDenied := func() {
				t.Helper()
				if p, replay, err := retry(); !errors.Is(err, ErrNoCapacity) || replay || p.ID != "" {
					t.Fatalf("expected retry refusal: id=%q replay=%t err=%v", p.ID, replay, err)
				}
				var charged bool
				if err := db.QueryRowContext(ctx, `SELECT
					EXISTS(SELECT 1 FROM operations WHERE project_id=$1 AND action='snapshot.publish' AND idempotency_key='race')
					OR EXISTS(SELECT 1 FROM snapshot_publication_reservations WHERE project_id=$1 AND (staging_released_at IS NULL OR remote_released_at IS NULL))
					OR EXISTS(SELECT 1 FROM snapshot_transfer_references WHERE project_id=$1 AND released_at IS NULL)`, denied.project).Scan(&charged); err != nil || charged {
					t.Fatalf("denied project acquired operation or holds: %t, %v", charged, err)
				}
			}
			checkDenied()
			if name == "verified" {
				c, err := s.NextPublication(ctx, cert, backend)
				if err != nil || c == nil || c.PublicationID != winner.publication.ID {
					t.Fatal("winner dispatch", err)
				}
				v, replay, err := s.CompletePublication(ctx, cert, PublicationResult{Command: *c, ManifestSHA256: strings.Repeat("e", 64)})
				if err != nil || replay || v.State != "verified" || !v.ValidFor(*c) {
					t.Fatal("winner verification", err)
				}
				checkDenied() // Verification alone cannot release the staging slot.
				release := hostruntime.ExportStatus{Version: 1, Command: *c, CommandSHA256: c.SHA256(), State: "released", Decision: &v.Decision}
				final, replay, err := s.CompletePublicationRelease(ctx, cert, release)
				if err != nil || replay || final.State != "released" || !final.ValidFor(*c) {
					t.Fatal("winner release", err)
				}
			} else if _, _, e = s.CancelPublication(ctx, winner.actor, winner.project, winner.publication.ID, "winner-cancel"); e != nil {
				t.Fatal(e)
			}
			if lifetime {
				// Cancellation frees the staging slot but does not erase history.
				checkDenied()
				var count int
				if e = db.QueryRowContext(ctx, `SELECT count(*) FROM snapshot_publications WHERE node_id=$1`, first.NodeID).Scan(&count); e != nil || count != 1024 {
					t.Fatal(count, e)
				}
				return
			}
			p, replay, err := retry()
			if err != nil || replay || p.ID == "" || p.ID == winner.publication.ID ||
				p.ProjectID != denied.project || p.SnapshotID != denied.snapshot || p.State != "pending" {
				t.Fatalf("denied project not admitted after release: replay=%t err=%v", replay, err)
			}
			if again, replay, err := retry(); err != nil || !replay || again.ID != p.ID || again.OperationID != p.OperationID {
				t.Fatal("retry did not replay the same admission", err)
			}
			// The retry owns the only active source reference and staging slot.
			// A verified predecessor still owes its independent remote charge.
			var held, retained bool
			if err := db.QueryRowContext(ctx, `SELECT
				r.remote_released_at IS NULL AND r.staging_released_at IS NULL AND f.released_at IS NULL
				AND old.staging_released_at IS NOT NULL AND source.released_at IS NOT NULL,
				old.remote_released_at IS NULL
				FROM snapshot_publication_reservations r JOIN snapshot_transfer_references f USING(publication_id)
				JOIN snapshot_publication_reservations old ON old.publication_id=$4
				JOIN snapshot_transfer_references source ON source.publication_id=old.publication_id
				WHERE r.publication_id=$1 AND r.project_id=$2 AND f.snapshot_id=$3`,
				p.ID, denied.project, denied.snapshot, winner.publication.ID).Scan(&held, &retained); err != nil || !held || retained != (name == "verified") {
				t.Fatalf("retry holds correct=%t previous remote charge retained=%t err=%v", held, retained, err)
			}
			if c, err := s.NextPublication(ctx, cert, backend); err != nil || c == nil || c.PublicationID != p.ID {
				t.Fatal("retry did not dispatch", err)
			}
		})
	}
}
