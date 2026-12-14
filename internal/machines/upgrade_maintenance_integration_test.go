//go:build integration

package machines

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"
)

func upgradeMaintenanceTx(t *testing.T, db *sql.DB, ctx context.Context) *sql.Tx {
	t.Helper()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tx.Rollback() })
	return tx
}

func TestUpgradeMaintenanceNewRequest(t *testing.T) {
	s, db, ctx, _ := admissionFixture(t)
	if _, err := s.SetNodeMaintenanceMode(ctx, "admin", "node-a", NodeMaintenanceTransition{From: NodeModeActive, To: NodeModeCordoned}); err != nil {
		t.Fatal(err)
	}
	generation := strings.Repeat("d", 64)
	for _, tc := range []struct {
		name, mutation, expected string
		want                     error
	}{
		{"cordoned", "", generation, nil},
		{"qualification pending", `UPDATE nodes SET qualification_epoch=qualification_epoch+1,qualification_id=NULL,qualification_valid_until=NULL`, generation, nil},
		{"different generation", "", strings.Repeat("a", 64), ErrConflict},
		{"missing generation", `UPDATE nodes SET reported_generation=NULL`, "", ErrConflict},
		{"active", `UPDATE node_capacities SET maintenance=false`, generation, ErrConflict},
		{"draining", `UPDATE node_capacities SET drain_only=true`, generation, ErrConflict},
		{"unconfigured", `DELETE FROM node_capacities`, generation, ErrConflict},
		{"partitioned", `UPDATE nodes SET last_heartbeat_at=clock_timestamp()-interval '2 minutes'`, generation, ErrConflict},
		{"future", `UPDATE nodes SET last_heartbeat_at=clock_timestamp()+interval '10 minutes'`, generation, ErrConflict},
		{"revoked", `UPDATE nodes SET state='Revoked', revoked_at=clock_timestamp()`, generation, ErrConflict},
		{"certificate not yet valid", `UPDATE nodes SET cert_not_before=clock_timestamp()+interval '1 minute'`, generation, ErrConflict},
		{"insufficient certificate life", `UPDATE nodes SET cert_not_after=clock_timestamp()+interval '29 minutes'`, generation, ErrConflict},
		{"sufficient certificate life", `UPDATE nodes SET cert_not_after=clock_timestamp()+interval '31 minutes'`, generation, nil},
		{"unbounded certificate", `UPDATE nodes SET cert_not_after='infinity'`, generation, ErrConflict},
		{"expired certificate", `UPDATE nodes SET cert_not_after=clock_timestamp()-interval '1 minute'`, generation, ErrConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := upgradeMaintenanceTx(t, db, ctx)
			if tc.mutation != "" {
				if _, err := tx.ExecContext(ctx, tc.mutation); err != nil {
					t.Fatal(err)
				}
			}
			lock, err := lockUpgradeMaintenance(ctx, tx, "admin", "node-a")
			if err != nil {
				t.Fatal("request lookup blocked", err)
			}
			p, err := lock.assessNew(ctx, tc.expected)
			if !errors.Is(err, tc.want) || (err == nil && p.NodeID != "node-a") || (err != nil && p.NodeID != "") {
				t.Fatalf("plan node %q, err %v, want %v", p.NodeID, err, tc.want)
			}
			if tc.name == "unconfigured" {
				var refusal *NodeMaintenanceRefusal
				if !errors.As(err, &refusal) || refusal.Reason != NodeCapacityUnset {
					t.Fatal("missing capacity treated as cordon", err)
				}
			}
		})
	}
	tx := upgradeMaintenanceTx(t, db, ctx)
	if _, err := lockUpgradeMaintenance(ctx, tx, "operator", "node-a"); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("operator", err)
	}
	if _, err := lockUpgradeMaintenance(ctx, tx, "admin", "missing"); !errors.Is(err, ErrInvalid) {
		t.Fatal("unknown node", err)
	}
}

func TestUpgradeMaintenanceRuntimeBlocks(t *testing.T) {
	s, db, ctx, _, c, _ := execStoreFixture(t)
	if _, err := s.SetNodeMaintenanceMode(ctx, "admin", c.NodeID, NodeMaintenanceTransition{From: NodeModeActive, To: NodeModeCordoned}); err != nil {
		t.Fatal(err)
	}
	p, err := s.NodeMaintenancePlan(ctx, "admin", c.NodeID)
	if err != nil || len(p.Upgrade.Blockers) != 1 || p.RuntimeDrained || p.ReportedGenerationSHA256 == "" {
		t.Fatal("fixture", p, err)
	}
	tx := upgradeMaintenanceTx(t, db, ctx)
	lock, err := lockUpgradeMaintenance(ctx, tx, "admin", c.NodeID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lock.assessNew(ctx, p.ReportedGenerationSHA256); !errors.Is(err, ErrConflict) {
		t.Fatal("running machine did not block", err)
	}
}

func TestUpgradeMaintenanceWaitsForUncordon(t *testing.T) {
	s, db, ctx, _ := admissionFixture(t)
	if _, err := s.SetNodeMaintenanceMode(ctx, "admin", "node-a", NodeMaintenanceTransition{From: NodeModeActive, To: NodeModeCordoned}); err != nil {
		t.Fatal(err)
	}
	writer := upgradeMaintenanceTx(t, db, ctx)
	var blocker int
	if err := writer.QueryRowContext(ctx, `SELECT pg_backend_pid() FROM nodes WHERE id='node-a' FOR UPDATE`).Scan(&blocker); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.ExecContext(ctx, `UPDATE node_capacities SET maintenance=false WHERE node_id='node-a'`); err != nil {
		t.Fatal(err)
	}
	reader := upgradeMaintenanceTx(t, db, ctx)
	var waiter int
	if err := reader.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&waiter); err != nil {
		t.Fatal(err)
	}
	var lock upgradeMaintenanceLock
	done := make(chan error, 1)
	wait, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	go func() {
		var err error
		lock, err = lockUpgradeMaintenance(wait, reader, "admin", "node-a")
		done <- err
	}()
	waitForUpgradeBlock(t, db, wait, blocker, waiter, done)
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := lock.assessNew(ctx, strings.Repeat("d", 64)); !errors.Is(err, ErrConflict) {
		t.Fatal("stale cordon after wait", err)
	}
}

func waitForUpgradeBlock(t *testing.T, db *sql.DB, wait context.Context, blocker, waiter int, done <-chan error) {
	t.Helper()
	for {
		var blocked bool
		if err := db.QueryRowContext(wait, `SELECT $1=ANY(pg_blocking_pids($2))`, blocker, waiter).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		select {
		case err := <-done:
			t.Fatal("reader did not wait for writer", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
}
