//go:build integration

package nodeteardown

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Model the independently published head in a scratch relation. Only the
// responder is product code. No schema or permission change for installations.
func TestRetainedPublicationInterruption(t *testing.T) {
	dsn := os.Getenv("SHAPEBOX_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	connect := func() *pgx.Conn {
		c, err := pgx.Connect(ctx, dsn)
		if err != nil {
			t.Fatal("cannot connect to disposable database")
		}
		return c
	}
	writer, reader := connect(), connect()
	defer reader.Close(ctx)
	name := pgx.Identifier{"retained_" + rand.Text()}.Sanitize()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	exec := func(c *pgx.Conn, rows int64, query string, args ...any) {
		t.Helper()
		tag, err := c.Exec(ctx, query, args...)
		must(err)
		if tag.RowsAffected() != rows {
			t.Fatalf("expected %d affected rows, got %d", rows, tag.RowsAffected())
		}
	}
	exec(reader, 0, "CREATE TABLE "+name+" (host bytea PRIMARY KEY, head bytea NOT NULL, pending bytea)")
	defer exec(reader, 0, "DROP TABLE "+name)
	defer func() { writer.Close(ctx) }()
	host, pins, obs := retainedFixture(t, nil)
	encode := func(v any) []byte { b, err := json.Marshal(v); must(err); return b }
	key, old, next := encode(host), encode(pins[:1]), encode(pins)
	exec(writer, 1, "INSERT INTO "+name+" (host,head) VALUES ($1,$2)", key, old)
	// A plain MVCC read would return the old head during an uncommitted
	// reservation. Refuse a busy row instead, including on the final read.
	current := func(ctx context.Context, h Host) ([]retainedPin, error) {
		var raw []byte
		err := reader.QueryRow(ctx, "SELECT head FROM "+name+" WHERE host=$1 AND pending IS NULL FOR SHARE NOWAIT", encode(h)).Scan(&raw)
		if err != nil {
			return nil, err
		}
		var got []retainedPin
		if json.Unmarshal(raw, &got) != nil || !retainedWitnessPins(got) {
			return nil, errRetainedWitness
		}
		return got, nil
	}
	pub, signer, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	verifier, original, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	snapshot := retainedWitnessSnapshot{Committed: true, Pins: pins, History: obs}
	for i, j := range obs.Journals {
		r, err := DecodeReceipt(j.Receipt)
		must(err)
		snapshot.Originals = append(snapshot.Originals, retainedOriginalFixture(t, retainedOriginalStatement{
			Host: host, NodeID: r.CP.NodeID, InstallPlanSHA256: r.Install.PlanDigest, Prefix: pins[:i+1],
			Report: VerifyReport{Status: StatusVerified, Checked: 11, Problems: []string{}},
		}, original))
	}
	w := retainedWitnessResponder{host: host, prior: pins[:1], key: [32]byte(pub), verifier: [32]byte(verifier), publisher: retainedPublisherFixture(current),
		observe: func(context.Context) (retainedWitnessSnapshot, error) { return snapshot, nil },
		sign:    func(_ context.Context, b []byte) ([]byte, error) { return ed25519.Sign(signer, b), nil },
	}
	check := func(ok bool) {
		t.Helper()
		got := (retainedWitness{key: pub, fetch: w.reply}).current(ctx, host)
		if ok && !slices.Equal(got, pins) || !ok && got != nil {
			t.Fatalf("expected accepted=%t, got %d pins", ok, len(got))
		}
	}
	check(false) // projection ahead of independent publication
	reserve := "UPDATE " + name + " SET pending=$3 WHERE host=$1 AND head=$2 AND pending IS NULL"
	finish := "UPDATE " + name + " SET head=pending,pending=NULL WHERE host=$1 AND head=$2 AND pending=$3"
	exec(writer, 0, "BEGIN")
	exec(writer, 1, reserve, key, old, next)
	_, err = current(ctx, host)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
		t.Fatalf("expected lock refusal, got %v", err)
	}
	check(false)
	must(writer.Close(ctx)) // interrupted before the intent committed
	writer = connect()
	exec(writer, 1, reserve, key, old, next)
	must(writer.Close(ctx)) // interrupted after intent, before publication
	writer = connect()
	if _, err = current(ctx, host); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("pending head visible: %v", err)
	}
	check(false)
	exec(writer, 0, reserve, key, old, next)
	exec(writer, 0, finish, key, old, old)
	exec(writer, 0, "BEGIN")
	exec(writer, 1, finish, key, old, next)
	check(false)
	exec(writer, 0, "ROLLBACK")
	check(false)
	exec(writer, 1, finish, key, old, next)
	must(writer.Close(ctx)) // lost acknowledgement, reconcile by reading
	writer = connect()
	exec(writer, 0, finish, key, old, next)
	exec(writer, 0, reserve, key, old, next)
	check(true)
	locked := false
	sign := w.sign
	w.sign = func(ctx context.Context, b []byte) ([]byte, error) {
		sig, err := sign(ctx, b)
		exec(writer, 0, "BEGIN")
		exec(writer, 1, "SELECT host FROM "+name+" WHERE host=$1 FOR UPDATE", key)
		locked = true
		return sig, err
	}
	check(false)
	if !locked {
		t.Fatal("did not reach the post-signing lock conflict")
	}
	exec(writer, 0, "ROLLBACK")
	w.sign = sign
	check(true)

	// A publisher can reserve the next receipt after the responder reads
	// the head but before the final observation returns. The stored proofs
	// still verify. They must not be handed out as the current head.
	observe := w.observe
	successor := encode(append(slices.Clone(pins), retainedPin{
		PlanSHA256: strings.Repeat("a", 64), ReceiptSHA256: strings.Repeat("b", 64),
	}))
	observations := 0
	w.observe = func(ctx context.Context) (retainedWitnessSnapshot, error) {
		observations++
		if observations == 2 {
			exec(writer, 1, reserve, key, next, successor)
		}
		return observe(ctx)
	}
	check(false)
	if observations != 2 {
		t.Fatal("did not interrupt final observation")
	}
	if _, err := current(ctx, host); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("pending append was not durable", err)
	}
}

// Two rows model two separately retained store heads. Both are in a single
// disposable database, so this exercises interruption and reconciliation,
// not independent administration or survival of a whole-database restore.
func TestRetainedPublisherReconnect(t *testing.T) {
	dsn := os.Getenv("SHAPEBOX_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	connect := func() *pgx.Conn {
		c, err := pgx.Connect(ctx, dsn)
		if err != nil {
			t.Fatal("cannot connect to disposable database")
		}
		return c
	}
	db := connect()
	defer func() { db.Close(ctx) }()
	table := pgx.Identifier{"publisher_" + rand.Text()}.Sanitize()
	exec := func(want int64, sql string, args ...any) {
		t.Helper()
		tag, err := db.Exec(ctx, sql, args...)
		if err != nil || tag.RowsAffected() != want {
			t.Fatal("unexpected publisher store result", tag, err)
		}
	}
	exec(0, "CREATE TABLE "+table+" (role text PRIMARY KEY, host bytea NOT NULL, pins bytea NOT NULL)")
	defer exec(0, "DROP TABLE "+table)
	encode := func(v any) []byte {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	p, s := retainedPublisherCase(t, nil)
	_, fork := retainedPublisherCase(t, func(p *Plan, r *Receipt) { p.CP.NodeID = "other"; r.CP = p.CP })
	host := encode(p.host)
	exec(2, "INSERT INTO "+table+" VALUES ('checkpoint',$1,$2),('history',$1,$2)", host, encode(p.prior))
	var writes []string
	lose := "checkpoint"
	store := func(role string) retainedPublicationStore {
		return retainedPublicationStore{
			read: func(c context.Context, h Host) ([]retainedPin, error) {
				var raw []byte
				err := db.QueryRow(c, "SELECT pins FROM "+table+" WHERE role=$1 AND host=$2 FOR SHARE NOWAIT", role, encode(h)).Scan(&raw)
				if err != nil {
					return nil, err
				}
				var pins []retainedPin
				if json.Unmarshal(raw, &pins) != nil || !bytes.Equal(raw, encode(pins)) {
					return nil, errRetainedWitness
				}
				return pins, nil
			},
			appendOne: func(c context.Context, h Host, prior []retainedPin, pin retainedPin) error {
				next := append(slices.Clone(prior), pin)
				tag, err := db.Exec(c, "UPDATE "+table+" SET pins=$4 WHERE role=$1 AND host=$2 AND pins=$3", role, encode(h), encode(prior), encode(next))
				if err != nil || tag.RowsAffected() != 1 {
					return errRetainedWitness
				}
				writes = append(writes, role)
				if role == lose {
					if err := db.Close(c); err != nil {
						t.Fatal(err)
					}
					db = connect()
					return errRetainedWitness
				}
				return nil
			},
		}
	}
	p.checkpoint, p.history = store("checkpoint"), store("history")
	check := checkPublishedHistory(t, ctx, &p, s)
	check(p.prior)
	if p.publish(ctx, s) == nil || !slices.Equal(writes, []string{"checkpoint"}) {
		t.Fatal("lost checkpoint acknowledgement accepted")
	}
	check(nil)
	if p.publish(ctx, fork) == nil || len(writes) != 1 {
		t.Fatal("replaced reserved successor")
	}
	check(nil)
	lose = "history"
	if p.publish(ctx, s) == nil || !slices.Equal(writes, []string{"checkpoint", "history"}) {
		t.Fatal("lost history acknowledgement accepted")
	}
	check(s.Pins)
	lose = ""
	if p.publish(ctx, s) != nil || p.publish(ctx, fork) == nil || len(writes) != 2 {
		t.Fatal("unexpected reconciliation")
	}
	// Restore just the publisher to an earlier backup. The checkpoint must
	// withhold a fresh signature even when the older prefix is still trusted.
	exec(1, "UPDATE "+table+" SET pins=$1 WHERE role='history'", encode(p.prior))
	check(nil)
	if p.publish(ctx, fork) == nil || len(writes) != 2 {
		t.Fatal("competing repair accepted")
	}
	if p.publish(ctx, s) != nil || !slices.Equal(writes, []string{"checkpoint", "history", "history"}) {
		t.Fatal("exact repair failed")
	}
	check(s.Pins)
	// A rolled-back checkpoint cannot be advanced by copying the publisher.
	exec(1, "UPDATE "+table+" SET pins=$1 WHERE role='checkpoint'", encode(p.prior))
	check(nil)
	if p.publish(ctx, s) == nil || len(writes) != 3 {
		t.Fatal("publication silently repaired a stale checkpoint")
	}
	// Even simultaneous rollback must fail below a separately pinned prefix.
	p.prior = slices.Clone(s.Pins)
	exec(1, "UPDATE "+table+" SET pins=$1 WHERE role='history'", encode(s.Pins[:1]))
	check(nil)
}

func checkPublishedHistory(t *testing.T, ctx context.Context, p *retainedPublisher, s retainedWitnessSnapshot) func([]retainedPin) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return func(want []retainedPin) {
		t.Helper()
		w := retainedWitness{key: p.key[:], fetch: p.reply}
		if got := w.challenge(ctx, p.host, retainedPublisherDomain); !slices.Equal(got, want) {
			t.Fatalf("expected %d pins, got %d", len(want), len(got))
		}
		// The witness has both original proofs even while publication is
		// incomplete. It may release the projection only after agreement.
		responder := retainedWitnessResponder{
			host: p.host, prior: p.prior, key: [32]byte(pub), verifier: p.verifier, publisher: w,
			observe: func(context.Context) (retainedWitnessSnapshot, error) { return s, nil },
			sign:    func(_ context.Context, b []byte) ([]byte, error) { return ed25519.Sign(key, b), nil },
		}
		client := retainedWitness{key: pub, fetch: responder.reply}
		got := client.verify(ctx, p.host, p.prior, func(_ context.Context, h Host, pins []retainedPin) bool {
			return retainedChainMatches(h, pins, s.History)
		})
		if got != slices.Equal(want, s.Pins) {
			t.Fatalf("unexpected witness result %t for %d published pins", got, len(want))
		}
	}
}
