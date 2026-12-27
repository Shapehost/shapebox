//go:build integration

package machines

import (
	"reflect"
	"testing"
)

// A stale prefix must neither hide the only Ready target nor receive holds.
// Use one publication fixture so both placement paths see the same pool.
func TestSchedulingLargePoolStalePrefix(t *testing.T) {
	s, db, ctx, _, snap, p, backend := publicationRestoreFixture(t)
	if _, err := db.ExecContext(ctx, `
 INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after,last_sequence,last_heartbeat_at,capabilities,reported_generation,qualification_epoch)
 SELECT 'early-'||i,pool,'early-'||i,decode(lpad(to_hex(i),64,'0'),'hex'),cert_not_before,cert_not_after,1,
 clock_timestamp()-interval '10 minutes',capabilities,reported_generation,1
 FROM nodes CROSS JOIN generate_series(1,1001) AS g(i) WHERE id='node-a';
 INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256,receipt_sha256,receipt,accepted_at,valid_until)
 SELECT md5(n.id),n.id,md5(n.id),1,q.generation_sha256,q.receipt_sha256,q.receipt,clock_timestamp(),q.valid_until
 FROM nodes n CROSS JOIN nodes source JOIN node_qualifications q ON q.id=source.qualification_id
 WHERE source.id='node-a' AND n.id LIKE 'early-%';
 UPDATE nodes n SET qualification_id=q.id,qualification_valid_until=q.valid_until
 FROM node_qualifications q WHERE q.node_id=n.id AND n.id LIKE 'early-%';
 INSERT INTO node_capacities(node_id,vcpus,memory_mib,disk_mib)
 SELECT id,4,4096,4096 FROM nodes WHERE id LIKE 'early-%'`); err != nil {
		t.Fatal(err)
	}
	var stale int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM node_inventory v JOIN node_capacities c ON c.node_id=v.id WHERE v.id<'node-a' AND v.state<>'Ready' AND NOT c.maintenance`).Scan(&stale); err != nil || stale != 1001 {
		t.Fatal("stale prefix", stale, err)
	}
	for _, tc := range []struct {
		name  string
		admit func() (Machine, bool, error)
	}{
		{"create", func() (Machine, bool, error) {
			return s.Create(ctx, "operator", "project", "large-create", snap.TemplateID)
		}},
		{"restore", func() (Machine, bool, error) {
			return s.RestorePublication(ctx, "operator", "project", p.ID, "large-restore", backend)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "restore" {
				// Fill the first candidate page with Ready but undersized nodes.
				if _, err := db.ExecContext(ctx, `UPDATE node_capacities SET memory_mib=1 WHERE node_id LIKE 'early-%';
 UPDATE nodes SET last_heartbeat_at=clock_timestamp() WHERE id IN (SELECT id FROM nodes WHERE id LIKE 'early-%' ORDER BY id LIMIT 128)`); err != nil {
					t.Fatal(err)
				}
				var ready int
				if err := db.QueryRowContext(ctx, `SELECT count(*) FROM node_inventory WHERE id LIKE 'early-%' AND state='Ready' AND readiness_scope='linux_microvm'`).Scan(&ready); err != nil || ready != 128 {
					t.Fatal("first page", ready, err)
				}
			}
			m, replay, err := tc.admit()
			if err != nil || replay || m.NodeID != "node-a" {
				t.Fatal(m.NodeID, replay, err)
			}
			if again, replayed, err := tc.admit(); err != nil || !replayed || !reflect.DeepEqual(again, m) {
				t.Fatal("replay", again.ID, replayed, err)
			}
			var held, foreign int
			if err := db.QueryRowContext(ctx, `SELECT count(*) FILTER(WHERE machine_id=$1 AND node_id='node-a' AND released_at IS NULL),count(*) FILTER(WHERE node_id LIKE 'early-%') FROM machine_reservations`, m.ID).Scan(&held, &foreign); err != nil || held != 1 || foreign != 0 {
				t.Fatal("reservations", held, foreign, err)
			}
		})
	}
	if ops, refs := restoreRows(t, db, ctx); ops != 1 || refs != 1 {
		t.Fatal("restore rows", ops, refs)
	}
}
