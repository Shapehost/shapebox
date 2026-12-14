//go:build integration && (darwin || linux)

package nodeteardown

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/pgtestcluster"
)

func TestRetainedPublisherAcrossClusters(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	checkpoint, history := pgtestcluster.New(t), pgtestcluster.New(t)
	first, second := checkpoint.Instance(t, ctx), history.Instance(t, ctx)
	if first.System == second.System {
		t.Fatal("expected distinct PostgreSQL systems")
	}
	p, s := retainedPublisherCase(t, nil)
	_, fork := retainedPublisherCase(t, func(p *Plan, r *Receipt) { p.CP.NodeID = "other"; r.CP = p.CP })
	encode := func(v any) []byte {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for _, db := range []*pgtestcluster.Cluster{checkpoint, history} {
		db.Exec(t, ctx, "CREATE TABLE published (host bytea PRIMARY KEY, pins bytea NOT NULL)")
		db.Exec(t, ctx, "INSERT INTO published VALUES ($1,$2)", encode(p.host), encode(p.prior))
		// A real database copy retained before the first append.
		db.Exec(t, ctx, "CREATE DATABASE earlier TEMPLATE postgres")
	}
	var outage *pgtestcluster.Cluster
	var writes int
	store := func(db *pgtestcluster.Cluster) retainedPublicationStore {
		return retainedPublicationStore{
			read: func(c context.Context, h Host) ([]retainedPin, error) {
				conn, err := db.Open(c)
				if err != nil {
					return nil, err
				}
				defer conn.Close(c)
				var raw []byte
				if err = conn.QueryRow(c, "SELECT pins FROM published WHERE host=$1 FOR SHARE NOWAIT", encode(h)).Scan(&raw); err != nil {
					return nil, err
				}
				var pins []retainedPin
				if json.Unmarshal(raw, &pins) != nil || !bytes.Equal(raw, encode(pins)) {
					return nil, errRetainedWitness
				}
				return pins, nil
			},
			appendOne: func(c context.Context, h Host, prior []retainedPin, pin retainedPin) error {
				conn, err := db.Open(c)
				if err != nil {
					return err
				}
				defer conn.Close(c)
				tag, err := conn.Exec(c, "UPDATE published SET pins=$3 WHERE host=$1 AND pins=$2", encode(h), encode(prior), encode(append(slices.Clone(prior), pin)))
				if err != nil || tag.RowsAffected() != 1 {
					return errRetainedWitness
				}
				writes++
				if db == outage {
					if err := db.Stop(); err != nil {
						t.Fatal("cannot stop fixture server", err)
					}
					return errRetainedWitness
				}
				return nil
			},
		}
	}
	p.checkpoint, p.history = store(checkpoint), store(history)
	check := checkPublishedHistory(t, ctx, &p, s)
	check(p.prior)
	restart := func(offline, online *pgtestcluster.Cluster, expected int) {
		t.Helper()
		before, peer := offline.Instance(t, ctx), online.Instance(t, ctx)
		outage = offline
		if p.publish(ctx, s) == nil || writes != expected {
			t.Fatal("lost acknowledgement accepted", expected)
		}
		if conn, err := offline.Open(ctx); err == nil {
			conn.Close(ctx)
			t.Fatal("server still reachable")
		}
		check(nil)
		if p.publish(ctx, s) == nil || writes != expected || online.Instance(t, ctx) != peer {
			t.Fatal("unexpected progress or peer restart during outage")
		}
		offline.Start(t)
		after := offline.Instance(t, ctx)
		if after.System != before.System || !after.Started.After(before.Started) || online.Instance(t, ctx) != peer {
			t.Fatal("unexpected restart identity")
		}
		if p.publish(ctx, fork) == nil || writes != expected {
			t.Fatal("competing successor advanced")
		}
	}
	restart(checkpoint, history, 1)
	check(nil)
	restart(history, checkpoint, 2)
	outage = nil
	check(s.Pins)
	if p.publish(ctx, s) != nil || writes != 2 {
		t.Fatal("lost acknowledgement wrote twice")
	}
	history.Database = "earlier"
	check(nil)
	if p.publish(ctx, fork) == nil || writes != 2 {
		t.Fatal("fork accepted after history rollback")
	}
	if p.publish(ctx, s) != nil || writes != 3 {
		t.Fatal("exact history reconciliation failed")
	}
	check(s.Pins)
	checkpoint.Database = "earlier"
	check(nil)
	if p.publish(ctx, s) == nil || writes != 3 {
		t.Fatal("replaced a stale checkpoint")
	}
	checkpoint.Exec(t, ctx, "UPDATE published SET pins=$1", encode(fork.Pins))
	check(nil)
	if p.publish(ctx, s) == nil || p.publish(ctx, fork) == nil || writes != 3 {
		t.Fatal("same-length divergence accepted")
	}
	checkpoint.Database = "postgres"
	check(s.Pins)
}
